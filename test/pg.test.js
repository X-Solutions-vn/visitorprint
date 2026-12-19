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
      const keys = [{}, matchKeys(events[0].signals), { heavyKey: matchKeys(events[7].signals).heavyKey }, { wideKey: matchKeys(events[1].signals).wideKey }];
      for (const ipPrefix of [...prefixes, '192.0.2']) for (const asn of [...asns, 1]) for (const ja4 of [...ja4s, 't13d1516h2_8daaf6152771_000000000000'])
        for (const [since, limit, perVisitor] of [[0, 500, 1], [1_700_000_000_020, 500, 3], [0, 5, 3], [1_700_000_000_039, 2, 1]]) for (const key of keys) {
          const q = { ipPrefix, asn, ja4, since, limit, perVisitor, ...key };
          assert.deepEqual(await store.candidates(q), lite.candidates(q), JSON.stringify(q));
        }
      for (let v = 0; v < 24; v++) {
        for (const limit of [1, 3, 50]) assert.deepEqual(await store.visits('V' + v, { limit }), lite.visits('V' + v, { limit }));
        assert.equal(await store.visitorExists('V' + v), lite.visitorExists('V' + v));
      }
      assert.equal(await store.visitorExists('v1'), false);
      for (const e of events) assert.deepEqual(await store.getEvent(e.requestId), e);
      assert.equal(await store.getEvent('missing'), null);
      assert.equal((await store.visits('V1')).length, 9);
    } finally { lite.close(); }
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
