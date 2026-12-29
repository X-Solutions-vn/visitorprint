import test from 'node:test';
import assert from 'node:assert/strict';
import { parseDump, replay } from '../bench/fpstalker.mjs';
import { COMPUTERS, PHONES, matrix } from '../bench/matrix.mjs';
import { simulate } from '../bench/site.mjs';

test('parseDump reads the rows of MySQL INSERT statements', () => {
  const dump = "-- dump\nINSERT INTO `t` (`counter`, `id`, `note`) VALUES\n(1, 'a', 'it''s \\'q\\' \\\\ \\n'),\n(2, 'b', NULL);\n" +
    "ALTER TABLE `t` ADD PRIMARY KEY (`counter`);\nINSERT INTO `t` (`counter`, `id`, `note`) VALUES\n(3, 'c', 'x, (y)');\n";
  assert.deepEqual([...parseDump(dump)], [
    { counter: '1', id: 'a', note: "it's 'q' \\ \n" },
    { counter: '2', id: 'b', note: null },
    { counter: '3', id: 'c', note: 'x, (y)' },
  ]);
  assert.throws(() => [...parseDump('INSERT INTO `t` (`a`, `b`) VALUES\n(1);')], /bad row/);
});

test('replay links a changed fingerprint of the same browser and keeps another browser apart', async () => {
  const a = { id: 'A', addressHttp: 'ip1', creationDate: '2016-01-01 10:00:00', updateDate: null, endDate: '2016-01-05 10:00:00',
    userAgentHttp: 'Mozilla/5.0 (Windows NT 10.0; rv:43.0) Gecko/20100101 Firefox/43.0', orderHttp: 'Host User-Agent', canvasJSHashed: 'c1',
    vendorWebGLJS: 'Intel Inc.', rendererWebGLJS: 'Intel Iris', fontsFlash: 'Arial, Calibri', fontsFlashHashed: 'f1', pluginsJSHashed: 'p1', platformJS: 'Win32',
    timezoneJS: '-60', resolutionJS: '1920x1080x24', languageHttp: 'fr', localJS: 'yes', sessionJS: 'yes', cookiesJS: 'yes', dntJS: 'NC', adBlock: 'no' };
  const updated = { ...a, creationDate: '2016-01-08 10:00:00', endDate: null, userAgentHttp: a.userAgentHttp.replace(/43/g, '44'), resolutionJS: '1600x900x24' };
  const b = { ...a, id: 'B', addressHttp: 'ip2', creationDate: '2016-01-02 10:00:00', endDate: '2016-01-02 10:00:00', canvasJSHashed: 'c2', fontsFlashHashed: 'f2', pluginsJSHashed: 'p2' };
  // A visits on Jan 1, 3 and 5 unchanged, then on Jan 8 with a new browser version and screen; B once, on Jan 2.
  const { idsPerBrowser, ...s } = await replay([a, updated, b], { every: 2 });
  assert.deepEqual(s, { visits: 5, linkable: 3, right: 3, wrong: 0, missed: 0, first: 2, merged: 0, exactSame: 2, exactMerged: 0, browsers: 2, oneId: 1 });
  assert.equal(idsPerBrowser, 1);
  assert.equal((await replay([a, updated, b], { every: 2, threshold: 0.99 })).missed, 1, 'a stricter threshold splits the updated browser');
});

test('the matrix counts returning visitors and strangers', async () => {
  const rows = await Array.fromAsync(matrix({ 'Mac, Safari': COMPUTERS['Mac, Safari'], 'iPhone, Safari': PHONES['iPhone, Safari'] }));
  const cell = want => { const rowsOf = rows.filter(r => Object.entries(want).every(([key, value]) => String(r[key]) === String(value))); return [rowsOf.filter(r => r.ok).length, rowsOf.length]; };
  assert.deepEqual(cell({ phone: false, stranger: null, changes: '', network: 'same address' }), [3, 3], 'one per absence');
  assert.deepEqual(cell({ phone: true, stranger: null, changes: '', network: 'same /24' }), [0, 3], 'a phone matches on its own address only');
  assert.deepEqual(cell({ phone: true, stranger: 'same', changes: '', network: 'same address' }), [0, 1], 'an equal phone behind one address is merged');
  assert.deepEqual(cell({ phone: true, stranger: 'other', changes: 'other phone size' }), [4, 4]);
  assert.ok(rows.every(r => !r.changes.some(change => change.startsWith('canvas'))), 'no change of a signal the browser does not send');
});

test('the made-up site is the same for one seed and counts every visit once', async () => {
  const groups = await simulate({ scale: 0.05 });
  assert.deepEqual(await simulate({ scale: 0.05 }), groups);
  for (const n of Object.values(groups)) {
    assert.equal(n.visits, n.machines + n.back);
    assert.equal(n.back, n.right + n.wrong + n.missed);
  }
  const { wrong, missed, merged } = groups['Mac Safari, 1 per address'];
  assert.deepEqual({ wrong, missed, merged }, { wrong: 0, missed: 0, merged: 0 }, 'alone at its address');
  assert.ok(groups['computer room, 40 equal PCs'].merged > 0, 'equal PCs behind one address are merged');
  const kept = await simulate({ scale: 0.05, lost: 0 });
  assert.ok(Object.values(kept).every(n => n.missed === 0), 'a stored ID is always found');
});
