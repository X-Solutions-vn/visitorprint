import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { openStore } from '../src/store.js';
import { matchKeys } from '../src/match.js';
import { DatabaseSync } from 'node:sqlite';

function ev(overrides = {}) {
  return { requestId: 'r1', visitorId: 'A', timestamp: 100, ipPrefix: '203.0.113', ja4: 'jaA', signals: { k: 'value' }, ip: null, userAgent: null, url: null, confidence: null, visitorFound: null, method: null, bot: null, tampering: null, ...overrides };
}

test('round-trip, duplicate IDs, visitors and candidates', () => {
  const store = openStore(':memory:');
  try {
    const events = [ev({requestId:'a1',timestamp:100,signals:{k:'old'}}),ev({requestId:'a2',timestamp:300,signals:{k:'new'}}),ev({requestId:'b',visitorId:'B',timestamp:200,ipPrefix:'other'}),ev({requestId:'c',visitorId:'C',timestamp:250,ja4:'other'}),ev({requestId:'d',visitorId:'D',timestamp:400,ipPrefix:'other',ja4:'other'}),ev({requestId:'e',visitorId:'E',timestamp:50})];
    for (const e of events) store.saveEvent(e);
    assert.deepEqual(store.getEvent('a2'), events[1]); assert.equal(store.getEvent('missing'), null);
    assert.equal(store.visitorExists('A'), true); assert.equal(store.visitorExists('a'), false);
    assert.throws(() => store.saveEvent(ev({requestId:'a1',visitorId:'changed'})));
    assert.deepEqual(store.getEvent('a1'), events[0]);
    assert.deepEqual(store.candidates({ipPrefix:'203.0.113',ja4:'jaA',since:100}), [{visitorId:'A',signals:{k:'new'}},{visitorId:'C',signals:{k:'value'}},{visitorId:'B',signals:{k:'value'}}]);
    assert.deepEqual(store.candidates({ipPrefix:'203.0.113',ja4:'jaA',since:100,limit:2}).map(x=>x.visitorId), ['A','C']);
    store.saveEvent(ev({requestId:'x1',visitorId:'X',timestamp:100,signals:{s:'inFilter'}}));
    store.saveEvent(ev({requestId:'x2',visitorId:'X',timestamp:200,ipPrefix:'10.0.0',signals:{s:'outside'}}));
    assert.deepEqual(store.candidates({ipPrefix:'203.0.113',ja4:null,since:0}).find(x=>x.visitorId==='X'), {visitorId:'X',signals:{s:'inFilter'}});
    assert.deepEqual(store.candidates({ipPrefix:null,ja4:null,since:0}), []);
  } finally { store.close(); }
});

test('candidates: wideKey keeps the events with that browser and canvas, heavyKey ranks its visitors first', () => {
  const store = openStore(':memory:');
  try {
    const signals = (canvas, fonts) => ({ uaFamily: 'u', canvas, fonts });
    store.saveEvent(ev({ requestId: 'h', visitorId: 'H', timestamp: 1, ipPrefix: 'other', signals: signals('c', 'f') }));
    store.saveEvent(ev({ requestId: 'w', visitorId: 'W', timestamp: 2, ipPrefix: 'other', signals: signals('c', 'g') }));
    store.saveEvent(ev({ requestId: 'x', visitorId: 'X', timestamp: 3, ipPrefix: 'other', signals: signals('d', 'f') }));
    const keys = matchKeys(signals('c', 'f'));
    const ids = o => store.candidates({ ipPrefix: null, ja4: 'jaA', since: 0, ...o }).map(c => c.visitorId);
    assert.deepEqual(ids({}), ['X', 'W', 'H']);
    assert.deepEqual(ids({ heavyKey: keys.heavyKey }), ['H', 'X', 'W']);
    assert.deepEqual(ids(keys), ['H', 'W']);
    assert.deepEqual(ids({ ...keys, limit: 1 }), ['H']);
  } finally { store.close(); }
});

test('visits ordering and limits', () => {
  const store = openStore(':memory:');
  try {
    store.saveEvent(ev({requestId:'t1',visitorId:'T',timestamp:7})); store.saveEvent(ev({requestId:'t2',visitorId:'T',timestamp:7}));
    assert.deepEqual(store.visits('T').map(e=>e.requestId), ['t2','t1']);
    for (let i=0;i<60;i++) store.saveEvent(ev({requestId:'w'+i,visitorId:'W',timestamp:i}));
    assert.equal(store.visits('W').length, 50); assert.deepEqual(store.visits('W',{limit:3}).map(e=>e.timestamp), [59,58,57]); assert.deepEqual(store.visits('unknown'), []);
  } finally { store.close(); }
});

test('file database retains data after reopen', () => {
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'visitorprint-store-')); const file=path.join(dir,'events.sqlite');
  try { const first=openStore(file); first.saveEvent(ev({requestId:'persist'})); first.close(); const second=openStore(file); try { assert.deepEqual(second.getEvent('persist'),ev({requestId:'persist'})); } finally { second.close(); } }
  finally { fs.rmSync(dir,{recursive:true,force:true}); }
});

test('webhook delivery leases, counts attempts and persists with its event', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'visitorprint-store-')); const file = path.join(dir, 'events.sqlite');
  try {
    const first = openStore(file);
    first.saveEvent(ev({ requestId: 'pending' }), 100);
    first.saveEvent(ev({ requestId: 'none' }));
    first.close();
    const store = openStore(file);
    try {
      assert.deepEqual(store.dueWebhooks(99, 500, 10), []);
      assert.deepEqual(store.dueWebhooks(100, 500, 10), [{ event: ev({ requestId: 'pending' }), tries: 0 }]);
      assert.deepEqual(store.dueWebhooks(100, 500, 10), []);
      assert.deepEqual(store.dueWebhooks(500, 900, 10), [{ event: ev({ requestId: 'pending' }), tries: 0 }]);
      store.setWebhook('pending', 1000);
      assert.deepEqual(store.dueWebhooks(1000, 2000, 10), [{ event: ev({ requestId: 'pending' }), tries: 1 }]);
      store.setWebhook('pending', null);
      assert.deepEqual(store.dueWebhooks(2000, 3000, 10), []);
    } finally { store.close(); }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});

test('candidates look up exact IP addresses', () => {
  const store = openStore(':memory:');
  try {
    store.saveEvent(ev({ requestId: 'ip1', visitorId: 'one', ip: '203.0.113.7' }));
    store.saveEvent(ev({ requestId: 'ip2', visitorId: 'two', ip: '203.0.113.9' }));
    assert.deepEqual(store.candidates({ ip: '203.0.113.7', since: 0 }), [{ visitorId: 'one', signals: { k: 'value' } }]);
    assert.deepEqual(store.candidates({ ip: null, since: 0 }), []);
  } finally { store.close(); }
});

test('file database uses WAL and saves while another connection reads', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'visitorprint-store-')); const file = path.join(dir, 'events.sqlite');
  let reader;
  try {
    const store = openStore(file);
    try {
      store.saveEvent(ev({ requestId: 'wal' }));
      reader = new DatabaseSync(file);
      reader.exec('BEGIN');
      reader.prepare('SELECT * FROM events').all();
      store.saveEvent(ev({ requestId: 'during-read' }));
      assert.equal(reader.prepare('PRAGMA journal_mode').get().journal_mode, 'wal');
    } finally { store.close(); }
  } finally {
    if (reader) { reader.exec('ROLLBACK'); reader.close(); }
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('velocity counts the events and distinct values of a visitor, an IP and a linkedId over 5 minutes, an hour and a day', () => {
  const store = openStore(':memory:');
  try {
    const now = 100_000_000;
    // V: 4 earlier events (1 in the last 5 minutes, 3 in the hour); W shares an IP and a linkedId; one event of V is too old.
    for (const [id, visitorId, ago, ip, linkedId, country] of [['a', 'V', 60000, '1.1.1.1', 'L', 'VN'], ['b', 'V', 600000, '2.2.2.2', null, 'VN'], ['c', 'V', 1200000, '1.1.1.1', 'M', 'SE'],
      ['d', 'V', 7200000, '3.3.3.3', 'L', null], ['e', 'W', 120000, '1.1.1.1', 'L', 'VN'], ['f', 'V', 86400000, '4.4.4.4', 'L', 'US']])
      store.saveEvent(ev({ requestId: id, visitorId, timestamp: now - ago, ip, linkedId, ipInfo: country && { country } }));
    const v = store.velocity({ visitorId: 'V', ip: '1.1.1.1', country: 'VN', linkedId: 'L', now, limit: 100 });
    assert.deepEqual(v.visitor, { earlier: 4, events: { '5m': 2, '1h': 4, '24h': 5 }, ip: { '5m': 1, '1h': 2, '24h': 3 }, country: { '5m': 1, '1h': 2, '24h': 2 }, linked_id: { '5m': 1, '1h': 2, '24h': 2 } });
    assert.deepEqual(v.ip, { earlier: 3, events: { '5m': 3, '1h': 4, '24h': 4 } });
    assert.deepEqual(v.linkedId, { earlier: 3, events: { '5m': 3, '1h': 3, '24h': 4 }, ip: { '5m': 1, '1h': 1, '24h': 2 }, visitor_id: { '5m': 2, '1h': 2, '24h': 2 } });
    const capped = store.velocity({ visitorId: 'V', now, limit: 2 });
    assert.deepEqual([capped.visitor.earlier, capped.visitor.events], [2, { '5m': 2, '1h': 3, '24h': 3 }], 'the newest `limit` earlier events');
    assert.deepEqual([capped.ip, capped.linkedId], [null, null], 'no IP or linkedId: nothing to count');
  } finally { store.close(); }
});

test('search: time range, visitor, linkedId, filter, order and pagination', async () => {
  const store = openStore(':memory:');
  try {
    for (let i = 0; i < 12; i++) store.saveEvent(ev({ requestId: 's' + i, visitorId: i % 2 ? 'odd' : 'even', timestamp: 1000 + Math.floor(i / 2), linkedId: i % 3 ? null : 'three', suspect: i > 8 }));
    const ids = result => result.events.map(e => e.requestId);
    assert.deepEqual(ids(await store.search({ limit: 3 })), ['s11', 's10', 's9'], 'newest first; one timestamp in insertion order');
    assert.deepEqual(ids(await store.search({ limit: 3, reverse: true })), ['s0', 's1', 's2']);
    assert.deepEqual(ids(await store.search({ limit: 9, start: 1001, end: 1004 })), ['s7', 's6', 's5', 's4'], 'start and end excluded');
    assert.deepEqual(ids(await store.search({ limit: 9, visitorId: 'odd', linkedId: 'three' })), ['s9', 's3']);
    assert.deepEqual(ids(await store.search({ limit: 9, match: e => e.suspect })), ['s11', 's10', 's9']);
    const pages = [];
    for (let after = null, page; !page || page.next; after = page.next) { page = await store.search({ limit: 5, after }); pages.push(ids(page)); }
    assert.deepEqual(pages, [['s11', 's10', 's9', 's8', 's7'], ['s6', 's5', 's4', 's3', 's2'], ['s1', 's0']]);
    const scan = await store.search({ limit: 2, match: e => e.requestId === 's0', maxScan: 5 });
    assert.deepEqual([ids(scan), scan.next !== null], [[], true], 'a rare filter stops after maxScan events with a cursor');
    assert.deepEqual(ids(await store.search({ limit: 2, match: e => e.requestId === 's0', after: scan.next })), ['s0']);
  } finally { store.close(); }
});

test('updateEvent, deleteVisitor and deleteBefore', () => {
  const store = openStore(':memory:');
  try {
    store.saveEvent(ev({ requestId: 'u1', linkedId: 'old', tag: { a: 1 } }));
    store.saveEvent(ev({ requestId: 'u2', timestamp: 50 }));
    store.saveEvent(ev({ requestId: 'k', visitorId: 'K', timestamp: 300 }));
    assert.deepEqual(store.updateEvent('u1', { linkedId: 'new', suspect: true }), { ...ev({ requestId: 'u1', linkedId: 'new', tag: { a: 1 } }), suspect: true });
    assert.deepEqual(store.getEvent('u1').linkedId, 'new');
    assert.deepEqual(store.velocity({ visitorId: 'X', linkedId: 'new', now: 200, limit: 10 }).linkedId.earlier, 1, 'the linked_id column follows');
    assert.equal(store.updateEvent('missing', { suspect: true }), null);
    assert.equal(store.deleteBefore(100), 1);
    assert.equal(store.deleteVisitor('A'), 1);
    assert.equal(store.deleteVisitor('A'), 0);
    assert.equal(store.visitorExists('A'), false);
    assert.equal(store.visitorExists('K'), true);
  } finally { store.close(); }
});

test('a table from an older version gains the new columns', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'visitorprint-store-')); const file = path.join(dir, 'old.sqlite');
  try {
    const old = new DatabaseSync(file);
    old.exec('CREATE TABLE events (id INTEGER PRIMARY KEY, request_id TEXT NOT NULL UNIQUE, visitor_id TEXT NOT NULL, ts BIGINT NOT NULL, ip_prefix TEXT, ja4 TEXT, asn BIGINT, data TEXT NOT NULL)');
    old.prepare('INSERT INTO events (request_id, visitor_id, ts, data) VALUES (?, ?, ?, ?)').run('o', 'A', 1, JSON.stringify(ev({ requestId: 'o', timestamp: 1 })));
    old.close();
    for (let i = 0; i < 2; i++) {
      const store = openStore(file);
      try {
        assert.equal(store.getEvent('o').requestId, 'o');
        store.saveEvent(ev({ requestId: 'n' + i, ip: '1.1.1.1' }));
        assert.equal(store.velocity({ visitorId: 'A', ip: '1.1.1.1', now: 200, limit: 10 }).ip.earlier, i + 1);
      } finally { store.close(); }
    }
  } finally { fs.rmSync(dir, { recursive: true, force: true }); }
});
