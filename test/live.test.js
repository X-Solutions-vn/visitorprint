import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { openStore } from '../src/store.js';
import { identify } from '../src/identify.js';
import { events, replay } from '../bench/live.mjs';
const fixture = JSON.parse(fs.readFileSync(new URL('./fixtures/edge-identify-body.json', import.meta.url)));
const DAY = 86400000, start = 1.7e12, UA = fixture.botd.userAgent.value;
test('live replay compares the fuzzy match with the stored token', async () => {
  const store = openStore(':memory:');
  try {
    const visit = async (t, c = {}, o = {}) => {
      const body = structuredClone(fixture);
      for (const [k, value] of Object.entries(c)) body.components[k] = { value };
      return identify({ store, body, ip: '203.0.113.7', userAgent: UA, ja4: null, tokenSecret: 's', now: start + t * DAY, ...o });
    };
    const a = await visit(0);
    await visit(1, {}, { cookieToken: a.visitorToken });
    await visit(2, { canvas: 'n', audio: 1 }, { cookieToken: a.visitorToken });
    await visit(3, { canvas: 'z', audio: 2, fonts: ['q'], math: 1 }, { cookieToken: a.visitorToken });
    await visit(4, { canvas: 'z', audio: 2, fonts: ['q'], math: 1 }); // fuzzy: no ground truth
    const P = { userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_7) Mobile' };
    const p = await visit(5, { platform: 'iPhone' }, P); await visit(6, { platform: 'iPhone' }, { ...P, ip: '198.51.100.7', cookieToken: p.visitorToken });
    await visit(40, {}, { cookieToken: a.visitorToken });
    const { changed, computers, phones } = await replay(events(store, 0));
    assert.deepEqual(computers, { visits: 5, back: 3, right: 2, wrong: 0, missed: 1, first: 1 + 1, merged: 0 });
    assert.deepEqual(phones, { visits: 2, back: 1, right: 0, wrong: 0, missed: 1, first: 1, merged: 0 });
    assert.deepEqual(Object.keys(changed).sort(), ['audio', 'canvas', 'fonts', 'math']);
  } finally { store.close(); }
});
