// The Postgres store on a real server: TEST_DATABASE_URL=postgres://user:password@host:5432/db npm test
// Each run works in a schema of its own and drops it. Skipped without the variable.
import test from 'node:test';
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import pg from 'pg';
import { openStore, openPgStore } from '../src/store.js';
import { createServer } from '../src/server.js';
import { identify } from '../src/identify.js';
import { matchKeys } from '../src/match.js';

const url = process.env.TEST_DATABASE_URL;
const fixture = JSON.parse(readFileSync(new URL('./fixtures/edge-identify-body.json', import.meta.url), 'utf8'));

test('Postgres store', { skip: !url && 'TEST_DATABASE_URL not set' }, async t => {
  const schema = 'visitorprint_test_' + randomBytes(4).toString('hex');
  const admin = new pg.Client({ connectionString: url });
  await admin.connect();
  await admin.query('CREATE SCHEMA ' + schema);
  const scoped = url + (url.includes('?') ? '&' : '?') + 'options=' + encodeURIComponent('-c search_path=' + schema);
  const stores = [];
  const open = async () => { const store = await openPgStore(scoped); stores.push(store); return store; };
  t.after(async () => {
    for (const store of stores) await store.close();
    await admin.query('DROP SCHEMA ' + schema + ' CASCADE');
    await admin.end();
  });

  await t.test('server processes starting together create the table once', async () => {
    await Promise.all([open(), open(), open(), open()]);
  });

  await t.test('same answers as the SQLite store', async () => {
    const store = await open(), lite = openStore(':memory:');
    try {
      const prefixes = ['203.0.113', '198.51.100', null];
      const asns = [64500, 64501, null];
      // The three full JA4s share their stable form.
      const ja4s = ['t13d1516h2_8daaf6152771_cca3cc876f32', 't13d1517h2_8daaf6152771_aaaaaaaaaaaa', 'other', null];
      const events = [];
      for (let i = 0; i < 200; i++) {
        const asn = asns[i % 5 % 3];
        // Timestamps repeat (ties broken by insertion order); text with a NUL and non-ASCII must survive the JSON column.
        events.push({ requestId: 'r' + i, visitorId: 'V' + (i * 7 % 23), timestamp: 1_700_000_000_000 + (i * 13 % 40), ipPrefix: prefixes[i % 3],
          ja4: ja4s[i % 4], ipInfo: asn === null ? null : { asn }, signals: { uaFamily: 'u' + (i % 2), canvas: 'c' + (i % 3), fonts: 'f' + (i % 5), k: 'v' + i }, linkedId: 'ünï\u0000' + i });
      }
      for (const e of events) { lite.saveEvent(e); await store.saveEvent(e); }
      await assert.rejects(store.saveEvent({ ...events[0], visitorId: 'changed' }), { code: '23505' });
      await assert.rejects(store.saveEvent({ requestId: events[0].requestId, visitorId: 'orphan', timestamp: events[0].timestamp, deviceKey: 'orphan-device', androidKey: 'orphan-android', signals: {} }), { code: '23505' });
      assert.equal(await store.visitor('orphan'), null);
      assert.equal(await store.deviceVisitor('orphan-device'), null);
      assert.equal(await store.deviceVisitor('orphan-android'), null);
      const keys = [{}, matchKeys(events[0].signals), { heavyKey: matchKeys(events[7].signals).heavyKey }, { wideKey: matchKeys(events[1].signals).wideKey }];
      for (const ipPrefix of [...prefixes, '192.0.2']) for (const asn of [...asns, 1]) for (const ja4 of [...ja4s, 't13d1516h2_8daaf6152771_000000000000'])
        for (const [since, limit, perVisitor] of [[0, 500, 1], [1_700_000_000_020, 500, 3], [0, 5, 3], [1_700_000_000_039, 2, 1]]) for (const key of keys) {
          const q = { ipPrefix, asn, ja4, since, limit, perVisitor, ...key };
          assert.deepEqual(await store.candidates(q), lite.candidates(q), JSON.stringify(q));
        }
      for (const ip of ['10.0.0.0', '10.0.0.1', null]) {
        const q = { ip, since: 0 };
        assert.deepEqual(await store.candidates(q), lite.candidates(q), JSON.stringify(q));
      }
      for (const linkedId of [events[0].linkedId, events[7].linkedId, 'none']) {
        const q = { linkedId, since: 0, perVisitor: 3 };
        assert.deepEqual(await store.candidates(q), lite.candidates(q), JSON.stringify(q));
      }
      assert.equal((await store.candidates({ linkedId: events[0].linkedId, since: 0, perVisitor: 3 })).length, 1);
      for (let v = 0; v < 24; v++) {
        for (const limit of [1, 3, 50]) assert.deepEqual(await store.visits('V' + v, { limit }), lite.visits('V' + v, { limit }));
        assert.deepEqual(await store.visitor('V' + v), lite.visitor('V' + v));
      }
      assert.equal(await store.visitor('v1'), null);
      // Device and Android keys (apps): the latest event with the key names the visitor.
      for (const [i, key] of [[0, 'k0'], [1, 'k1'], [2, 'k0']]) { const e = { ...events[i], requestId: 'd' + i, timestamp: 1_700_000_000_100 + i, deviceKey: key, androidKey: 'a' + key }; lite.saveEvent(e); await store.saveEvent(e); }
      for (const key of ['k0', 'k1', 'none']) assert.equal(await store.deviceVisitor(key), lite.deviceVisitor(key));
      for (const key of ['ak0', 'ak1', 'k0']) assert.equal(await store.deviceVisitor(key), lite.deviceVisitor(key));
      assert.equal(await store.deviceVisitor('k0'), events[2].visitorId);
      assert.equal(await store.deviceVisitor('ak0'), events[2].visitorId);
      for (const e of events) assert.deepEqual(await store.getEvent(e.requestId), e);
      assert.equal(await store.getEvent('missing'), null);
      assert.equal((await store.visits('V1')).length, 9);
      // Velocity, search, update and delete: same answers too. linkedIds hold a NUL, which Postgres refuses in a TEXT column.
      const now = 1_700_000_000_030;
      for (let i = 0; i < 40; i++) {
        const e = { ...events[i], requestId: 'q' + i, timestamp: now - i * 250000, ip: '10.0.0.' + (i % 6), linkedId: i % 4 ? 'ünï\u0000' + (i % 3) : null, ipInfo: { asn: 1, country: ['VN', 'SE', null][i % 3] } };
        lite.saveEvent(e); await store.saveEvent(e);
      }
      for (const visitorId of ['V0', 'V5', 'none']) for (const ip of ['10.0.0.1', null]) for (const linkedId of ['ünï\u00001', null]) for (const limit of [10000, 3]) {
        const q = { visitorId, ip, country: 'VN', linkedId, now, limit };
        assert.deepEqual(await store.velocity(q), lite.velocity(q), JSON.stringify(q));
      }
      for (const o of [{}, { reverse: true }, { start: now - 5000000, end: now }, { visitorId: 'V3' }, { linkedId: 'ünï\u00002' }, { match: e => e.ip === '10.0.0.2' }, { maxScan: 7, match: e => e.ip === '10.0.0.5' }])
        for (const limit of [1, 4, 100]) {
          // Cursors hold row ids, which differ (the failed insert above used one of Postgres's), so pages are compared by events.
          const pages = async s => { const out = []; for (let after = null, page; !page || page.next; after = page.next) { page = await s.search({ ...o, limit, after }); out.push([page.events, !page.next]); } return out; };
          assert.deepEqual(await pages(store), await pages(lite), JSON.stringify({ ...o, limit }));
        }
      const change = { linkedId: 'x\u0000y', tag: { t: 'ü' }, suspect: true };
      assert.deepEqual(await store.updateEvent('q1', change), lite.updateEvent('q1', change));
      assert.deepEqual(await store.getEvent('q1'), lite.getEvent('q1'));
      assert.equal(await store.updateEvent('missing', change), null);
      assert.equal(await store.deleteBefore(now - 9000000), lite.deleteBefore(now - 9000000));
      assert.equal(await store.deleteVisitor('V2'), lite.deleteVisitor('V2'));
      assert.equal(await store.deleteVisitor('V2'), 0);
    } finally { lite.close(); }
  });

  await t.test('a table from an older version gains the new columns, with several processes opening it', async () => {
    const legacy = 'visitorprint_old_' + randomBytes(4).toString('hex');
    await admin.query(`CREATE SCHEMA ${legacy}; CREATE TABLE ${legacy}.events (id BIGSERIAL PRIMARY KEY, request_id TEXT NOT NULL UNIQUE, visitor_id TEXT NOT NULL, ts BIGINT NOT NULL, ip_prefix TEXT, ja4 TEXT, asn BIGINT, data TEXT NOT NULL); ALTER TABLE ${legacy}.events ADD COLUMN device_key TEXT, ADD COLUMN android_key TEXT`);
    try {
      await admin.query(`INSERT INTO ${legacy}.events (request_id, visitor_id, ts, data, device_key, android_key) VALUES ('old-1', 'A', 10, '{}', 'device-A', NULL), ('old-2', 'A', 20, '{}', NULL, 'android-A')`);
      const scopedOld = url + (url.includes('?') ? '&' : '?') + 'options=' + encodeURIComponent('-c search_path=' + legacy);
      const opened = await Promise.all([1, 2, 3].map(() => openPgStore(scopedOld)));
      try {
        assert.deepEqual(await opened[1].visitor('A'), { firstSeen: 10, lastSeen: 20, hardware: null, hardwareChangedAt: null });
        assert.equal(await opened[1].deviceVisitor('device-A'), 'A');
        assert.equal(await opened[1].deviceVisitor('android-A'), 'A');
        await opened[0].saveEvent({ requestId: 'o', visitorId: 'A', timestamp: 1, ip: '1.1.1.1', signals: {} });
        assert.equal((await opened[1].velocity({ visitorId: 'A', ip: '1.1.1.1', now: 2, limit: 10 })).ip.earlier, 1);
      } finally { for (const s of opened) await s.close(); }
    } finally { await admin.query(`DROP SCHEMA ${legacy} CASCADE`); }
  });

  await t.test('batched saves isolate duplicate calls and rollbacks forget repeat keys', async () => {
    const store = await open();
    const originalQuery = pg.Client.prototype.query;
    let queryCount = 0;
    pg.Client.prototype.query = function (...args) { queryCount++; return originalQuery.apply(this, args); };
    try {
      const calls = Array.from({ length: 200 }, (_, i) => store.saveEvent({ requestId: 'batch-' + i, visitorId: 'batch-' + i, timestamp: 1_700_000_100_000 + i, signals: {} }));
      await Promise.all(calls);
    } finally { pg.Client.prototype.query = originalQuery; }
    assert.ok(queryCount < 60, `200 concurrent saves used ${queryCount} queries`);
    const countClient = new pg.Client({ connectionString: scoped });
    await countClient.connect();
    const count = await countClient.query('SELECT COUNT(*) FROM events WHERE request_id LIKE $1', ['batch-%']);
    await countClient.end();
    assert.equal(Number(count.rows[0].count), 200);
    const duplicate = await Promise.allSettled([
      store.saveEvent({ requestId: 'batch-duplicate', visitorId: 'batch-dupe-a', timestamp: 1, signals: {} }),
      store.saveEvent({ requestId: 'batch-duplicate', visitorId: 'batch-dupe-b', timestamp: 1, signals: {} }),
    ]);
    assert.equal(duplicate.filter(result => result.status === 'rejected').length, 1);
    const event = { requestId: 'rollback-1', visitorId: 'rollback-v', timestamp: 1_700_000_200_000, ip: '1.1.1.1', ipPrefix: '1.1.1', signals: { uaFamily: 'same' } };
    await store.saveEvent(event);
    await assert.rejects(store.locked('rollback-test', async locked => {
      await locked.saveEvent({ ...event, requestId: 'rollback-2', timestamp: event.timestamp + 1 });
      throw new Error('rollback');
    }), /rollback/);
    await store.saveEvent({ ...event, requestId: 'rollback-3', timestamp: event.timestamp + 2 });
    const scopedClient = new pg.Client({ connectionString: scoped });
    await scopedClient.connect();
    const row = await scopedClient.query('SELECT heavy_key FROM events WHERE request_id = $1', ['rollback-3']);
    await scopedClient.end();
    assert.notEqual(row.rows[0].heavy_key, null);
  });

  await t.test('two stores lease each webhook to only one process', async () => {
    const a = await open(), b = await open();
    const event = { requestId: 'webhook', visitorId: 'W', timestamp: 1, signals: {} };
    await a.saveEvent(event, 100);
    const results = await Promise.all([a.dueWebhooks(100, 500, 10), b.dueWebhooks(100, 500, 10)]);
    assert.equal(results.flat().length, 1);
  });

  await t.test('simultaneous first visits handled by two server processes get one visitorId', async () => {
    // A second instance of identify.js has a per-prefix queue of its own, as another process would; only the database lock
    // keeps the two from both looking up before either saves.
    const { identify: other } = await import('../src/identify.js?other-process');
    const [a, b] = [await open(), await open()];
    const visit = (run, store, ip, body = structuredClone(fixture)) => run({ store, body, ip, userAgent: fixture.botd.userAgent.value, tokenSecret: 's' });
    for (let i = 0; i < 10; i++) {
      const [x, y] = await Promise.all([visit(identify, a, `10.0.${i}.1`), visit(other, b, `10.0.${i}.2`)]);
      assert.equal(x.event.visitorId, y.event.visitorId);
      assert.deepEqual([x.event.method, y.event.method].sort(), ['fuzzy', 'new']);
    }
    await assert.rejects(visit(other, b, '10.0.0.3', null), TypeError);
    assert.equal((await visit(identify, a, '10.0.0.4')).event.method, 'fuzzy', 'a failed call releases its lock');
  });

  await t.test('a visit under way while its visitor is deleted does not bring the visitor back', async () => {
    const [store, other] = [await open(), await open()];
    const visit = (store, ip, options = {}) => identify({ store, body: structuredClone(fixture), ip, userAgent: fixture.botd.userAgent.value, tokenSecret: 's', ...options });
    const gone = async (id, result, ip) => {
      assert.deepEqual([result.event.method, result.event.visitorId === id], ['new', false]);
      assert.deepEqual([await other.visitor(id), await other.visits(id)], [null, []]);
      assert.equal((await visit(store, ip, { cookieToken: result.visitorToken })).event.visitorId, result.event.visitorId, 'the visit was saved as a new visitor');
    };
    // Its token named the visitor, which is deleted before the visit is saved.
    const a = await visit(store, '10.1.0.1');
    await gone(a.event.visitorId, await visit({ ...store, saveEvent: async (event, ...rest) => { await other.deleteVisitor(a.event.visitorId); return store.saveEvent(event, ...rest); } }, '10.1.0.1', { cookieToken: a.visitorToken }), '10.1.0.1');
    // Found by its signals and deleted before its row is read, then before the visit is saved.
    for (const [ip, name] of [['10.1.1.1', 'visitor'], ['10.1.2.1', 'saveEvent']]) {
      const { event: { visitorId } } = await visit(store, ip);
      const slow = { ...store, locked: (key, fn) => store.locked(key, s => fn({ ...s, [name]: async (...args) => { await other.deleteVisitor(visitorId); return s[name](...args); } })) };
      await gone(visitorId, await visit(slow, ip), ip);
    }
    for (let i = 0; i < 40; i++) {
      const ip = `10.2.${i}.1`, { event: { visitorId }, visitorToken } = await visit(store, ip);
      const [, count] = await Promise.all([visit(store, ip, { cookieToken: visitorToken }), new Promise(resolve => setTimeout(resolve, i % 4)).then(() => other.deleteVisitor(visitorId))]);
      assert.deepEqual([count, await other.visitor(visitorId), await other.visits(visitorId)], [1, null, []]);
    }
  });

  await t.test('trimVisitor deletes the events of a visitor 500 at a time, skips those another statement holds and leaves them to deleteVisitor', async () => {
    const store = await open();
    await Promise.all(Array.from({ length: 1520 }, (_, i) => store.saveEvent({ requestId: 'busy-' + i, visitorId: 'busy', timestamp: 1_700_000_300_000 + i, signals: {} })));
    await store.saveEvent({ requestId: 'busy-other', visitorId: 'busy-other', timestamp: 1, signals: {} });
    const holder = new pg.Client({ connectionString: scoped });
    await holder.connect();
    try {
      // As the statement of a second deletion under way would: 500 of the events are locked. A call that waited for them would end by the store's query_timeout.
      await holder.query('BEGIN');
      assert.equal((await holder.query('SELECT id FROM events WHERE visitor_id = $1 ORDER BY id LIMIT 500 FOR UPDATE', ['busy'])).rowCount, 500);
      const counts = [];
      for (let i = 0; i < 4; i++) counts.push(await store.trimVisitor('busy'));
      assert.deepEqual(counts, [500, 500, 20, 0]);
      assert.notEqual(await store.visitor('busy'), null);
    } finally { await holder.query('ROLLBACK'); await holder.end(); }
    assert.equal((await store.visits('busy', { limit: 1000 })).length, 500);
    assert.equal(await store.deleteVisitor('busy'), 1);
    assert.deepEqual([await store.visitor('busy'), await store.visits('busy')], [null, []]);
    assert.equal((await store.visits('busy-other')).length, 1);
  });

  await t.test('two servers on one database identify the same browser', async () => {
    const a = createServer({ store: await open(), tokenSecret: 's', apiKey: 'k' });
    const b = createServer({ store: await open(), tokenSecret: 's', apiKey: 'k' });
    const [ua, ub] = [await a.listen(0), await b.listen(0)];
    try {
      const post = async (to, headers = {}) => {
        const res = await fetch(to.url + '/identify', { method: 'POST', headers: { 'content-type': 'application/json', 'user-agent': fixture.botd.userAgent.value, ...headers }, body: JSON.stringify(fixture) });
        assert.equal(res.status, 200);
        return { ...(await res.json()), cookie: res.headers.get('set-cookie').split(';')[0] };
      };
      const api = path => fetch(ua.url + path, { headers: { 'auth-api-key': 'k' } }).then(res => res.json());
      const first = await post(ua);
      assert.equal(first.visitorFound, false);
      const fuzzy = await post(ub); // the other process, no cookie: found by fingerprint on the same /24
      assert.equal(fuzzy.visitorId, first.visitorId);
      const stored = await post(ub, { cookie: first.cookie });
      assert.equal(stored.visitorId, first.visitorId);
      assert.equal((await api('/events/' + fuzzy.requestId)).method, 'fuzzy');
      assert.equal((await api('/events/' + stored.requestId)).method, 'stored');
      assert.deepEqual((await api('/visitors/' + first.visitorId + '?limit=2')).visits.map(e => e.requestId), [stored.requestId, fuzzy.requestId]);
    } finally { await a.close(); await b.close(); }
  });
});
