// Offline accuracy check on real fingerprints: the FP-Stalker dataset (github.com/Spirals-Team/FPStalker, files
// extension1.txt.tar.gz + extension2.txt.tar.gz), 14,998 fingerprints of 1,819 browsers from the AmIUnique extension
// (2015-10 to 2017), each tagged with the browser it came from.
// Every fingerprint is replayed each `every` days of its lifetime, in time order, through identify() with the cookie and
// storage wiped before every visit, so only the fuzzy match can recognise a browser (the incognito case), and the
// visitorIds are compared with the dataset's browser ids.
// A proxy, not production accuracy: 2016 signals (Flash fonts, no audio, timezone as a UTC offset that moves with DST),
// hashed IPs (one /24 per address), no TLS data (`--ja4 family` puts the browser family in its place: every user of a
// browser shares a JA4, so it only widens the candidates).
// Usage: node bench/fpstalker.mjs extension1.txt extension2.txt [--every 3] [--threshold 0.8] [--wide 0.95] [--ja4 family|none]
import { readFileSync } from 'node:fs';
import { THRESHOLD, WIDE_THRESHOLD } from '../src/match.js';
import { parseArgs } from 'node:util';
import { identify } from '../src/identify.js';
import { openStore } from '../src/store.js';

const DAY = 86400000;
const UNESCAPE = { n: '\n', r: '\r', t: '\t', 0: '\0' };
// One value of a VALUES tuple and the character after it (',' or ')').
const VALUE = /\s*(?:'((?:[^'\\]+|\\[\s\S]|'')*)'|(NULL)|([-\d.eE+]+))\s*([,)])/y;

// Rows of the INSERT statements of a MySQL dump, as objects keyed by column name.
export function* parseDump(text) {
  const insert = /INSERT INTO `\w+` \(([^)]*)\) VALUES\s*/g;
  for (let m; (m = insert.exec(text));) {
    const columns = m[1].split(',').map(name => name.trim().slice(1, -1));
    let i = insert.lastIndex;
    while (text[i] === '(') {
      const values = [];
      VALUE.lastIndex = i + 1;
      for (let v; (v = VALUE.exec(text));) {
        values.push(v[1] !== undefined ? v[1].replace(/\\([\s\S])|''/g, (_, c) => (c === undefined ? "'" : UNESCAPE[c] ?? c)) : v[2] ? null : v[3]);
        if (v[4] === ')') break;
      }
      if (values.length !== columns.length) throw new Error('bad row at offset ' + i);
      yield Object.fromEntries(columns.map((name, k) => [name, values[k]]));
      for (i = VALUE.lastIndex; text[i] === ',' || /\s/.test(text[i] ?? ''); i++);
    }
    insert.lastIndex = i;
  }
}

const FAMILIES = [['edge', /Edge\//], ['opera', /OPR\/|Opera/], ['chrome', /Chrome\//], ['firefox', /Firefox\//], ['safari', /Safari\//], ['ie', /Trident\/|MSIE /]];
const family = userAgent => FAMILIES.find(([, pattern]) => pattern.test(userAgent ?? ''))?.[0] ?? 'other';
const time = text => Date.parse(text.replace(' ', 'T') + 'Z');

// The FP-Stalker columns that have a FingerprintJS counterpart, under its component names so match.js weights apply.
// No WebGL (75% of rows) or no Flash (63%) is left out, not sent as one value shared by thousands of browsers: FingerprintJS
// reads WebGL and fonts without Flash, so it has a real value there.
function components(r) {
  const values = {
    canvas: r.canvasJSHashed, plugins: r.pluginsJSHashed,
    webGlBasics: r.vendorWebGLJS && r.vendorWebGLJS !== 'Not supported' ? { vendorUnmasked: r.vendorWebGLJS, rendererUnmasked: r.rendererWebGLJS } : null,
    fonts: r.fontsFlash && !r.fontsFlash.startsWith('Flash ') ? r.fontsFlashHashed : null,
    platform: r.platformJS, timezone: r.timezoneJS, screenResolution: r.resolutionJS, languages: r.languageHttp, localStorage: r.localJS,
    sessionStorage: r.sessionJS, cookiesEnabled: r.cookiesJS, doNotTrack: r.dntJS, domBlockers: r.adBlock,
  };
  return Object.fromEntries(Object.entries(values).filter(([, value]) => value != null).map(([name, value]) => [name, { value }]));
}

export async function replay(rows, { every = 3, threshold = THRESHOLD, wide = WIDE_THRESHOLD, ja4 = 'family' } = {}) {
  const visits = [], ips = new Map();
  for (const r of rows) {
    if (!ips.has(r.addressHttp)) ips.set(r.addressHttp, `10.${(ips.size >> 8) & 255}.${ips.size & 255}.1`);
    const start = time(r.creationDate), end = time(r.endDate ?? r.updateDate ?? r.creationDate);
    for (let t = start; t === start || t <= end; t += every * DAY) visits.push({ t, r });
  }
  visits.sort((a, b) => a.t - b.t); // stable: same-time visits keep the dump order
  const store = openStore(':memory:');
  const owner = new Map(), lastSeen = new Map(), idsOf = new Map(), hashOf = new Map(), hashOwner = new Map();
  const n = { visits: visits.length, linkable: 0, right: 0, wrong: 0, missed: 0, first: 0, merged: 0, exactSame: 0, exactMerged: 0 };
  for (const { t, r } of visits) {
    const body = { components: components(r) };
    const { event } = await identify({ store, body, ip: ips.get(r.addressHttp), userAgent: r.userAgentHttp, headerOrder: r.orderHttp,
      ja4: ja4 === 'family' ? family(r.userAgentHttp) : null, tokenSecret: 'bench', now: t, threshold, wideThreshold: wide });
    if (event.method === 'new') owner.set(event.visitorId, r.id);
    const right = owner.get(event.visitorId) === r.id;
    // Baseline: open-source FingerprintJS, whose visitorId is a hash of all its signals.
    const hash = JSON.stringify(body.components);
    if (t - (lastSeen.get(r.id) ?? -Infinity) <= 30 * DAY) {
      n.linkable++;
      if (event.method === 'new') n.missed++;
      else if (right) n.right++;
      else n.wrong++;
      if (hashOf.get(r.id) === hash) n.exactSame++;
    } else {
      n.first++;
      if (!right) n.merged++;
      if ((hashOwner.get(hash) ?? r.id) !== r.id) n.exactMerged++;
    }
    lastSeen.set(r.id, t);
    hashOf.set(r.id, hash);
    if (!hashOwner.has(hash)) hashOwner.set(hash, r.id);
    if (!idsOf.has(r.id)) idsOf.set(r.id, new Set());
    idsOf.get(r.id).add(event.visitorId);
  }
  store.close();
  const counts = [...idsOf.values()].map(ids => ids.size);
  return { ...n, browsers: counts.length, idsPerBrowser: counts.reduce((a, b) => a + b, 0) / counts.length, oneId: counts.filter(k => k === 1).length / counts.length };
}

if (import.meta.main) {
  const { values: o, positionals: files } = parseArgs({ allowPositionals: true, options: {
    every: { type: 'string', default: '3' }, threshold: { type: 'string', default: String(THRESHOLD) }, wide: { type: 'string', default: String(WIDE_THRESHOLD) }, ja4: { type: 'string', default: 'family' } } });
  const keep = ['id', 'addressHttp', 'creationDate', 'updateDate', 'endDate', 'userAgentHttp', 'orderHttp', 'canvasJSHashed', 'vendorWebGLJS', 'rendererWebGLJS',
    'fontsFlash', 'fontsFlashHashed', 'pluginsJSHashed', 'platformJS', 'timezoneJS', 'resolutionJS', 'languageHttp', 'localJS', 'sessionJS', 'cookiesJS', 'dntJS', 'adBlock'];
  const rows = [];
  for (const file of files) for (const row of parseDump(readFileSync(file, 'utf8'))) rows.push(Object.fromEntries(keep.map(k => [k, row[k]])));
  const s = await replay(rows, { every: Number(o.every), threshold: Number(o.threshold), wide: Number(o.wide), ja4: o.ja4 });
  const pct = (a, b) => (100 * a / b).toFixed(1) + '%';
  console.log(`${s.visits} visits of ${s.browsers} browsers (every ${o.every} days, threshold ${o.threshold}, other networks ${o.wide}, ja4 ${o.ja4}), storage wiped every visit`);
  console.log(`back within 30 days: ${s.linkable}; same visitorId ${pct(s.right, s.linkable)}, another browser's ${pct(s.wrong, s.linkable)}, new ${pct(s.missed, s.linkable)}` +
    ` (exact hash: same ${pct(s.exactSame, s.linkable)})`);
  console.log(`first visits (or back after 30+ days): ${s.first}; merged into another browser ${pct(s.merged, s.first)} (exact hash: ${pct(s.exactMerged, s.first)})`);
  console.log(`visitorIds per browser: ${s.idsPerBrowser.toFixed(2)}; one visitorId for the whole period: ${pct(s.oneId, 1)}`);
}
