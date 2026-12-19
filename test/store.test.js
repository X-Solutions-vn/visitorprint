import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { openStore } from '../src/store.js';
import { matchKeys } from '../src/match.js';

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
