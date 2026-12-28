// Replays stored visits whose visitor is known for certain, without their stored ID, and reports how often identify() finds the
// same visitor. It writes no visits, but opening the database of an older version adds the missing columns, tables and indexes,
// as starting the server does.
// Run: node bench/live.mjs visitorprint.db|postgres://... [--days 90] [--threshold 0.8] [--wide 0.95]
// A visitor who cleared the stored ID before this server saw it counts as new, so some of "another visitor's" and "merged"
// are the same person.
import { parseArgs } from 'node:util';
import { hash } from 'node:crypto';
import fs from 'node:fs';
import { THRESHOLD, WIDE_THRESHOLD } from '../src/match.js';
import { identify } from '../src/identify.js';
import { openStore, openPgStore } from '../src/store.js';

const DAY = 86400000;
// identify() tells an iPad (it sends the User-Agent of a Mac) by its touch points. Stored signals are hashes, so any other
// value than the hash of "no touch" stands for a touch screen.
const NO_TOUCH = hash('sha256', JSON.stringify({ maxTouchPoints: 0, touchEvent: false, touchStart: false })).slice(0, 12);
const PHONE = /Mobi|Android|iPhone|iPad|iPod/;

export async function* events(store, start) {
  for (let after = null; ;) {
    const page = await store.search({ start, reverse: true, limit: 500, after });
    yield* page.events;
    if (!(after = page.next)) return;
  }
}

// Only visits whose visitor is known for certain take part: verified ones that brought the stored ID or began a new visitor.
// Fuzzy matches are what is measured, apps have a device ID. back: the visitor was seen in the previous 30 days; right: it got
// its own visitorId again, wrong: another visitor's, missed: a new one. merged: a first visit that got an existing visitorId.
// changed: the signals that differ from the visitor's previous visit, over the missed ones. threshold and wide try other bars.
export async function replay(list, { threshold = THRESHOLD, wide = WIDE_THRESHOLD } = {}) {
  const store = openStore(':memory:');
  const owner = new Map(), last = new Map(), changed = new Map();
  const count = () => ({ visits: 0, back: 0, right: 0, wrong: 0, missed: 0, first: 0, merged: 0 });
  const totals = { computers: count(), phones: count() };
  try {
    for await (const e of list) {
      if (!e.verified || !['new', 'stored'].includes(e.method) || e.deviceKey || e.androidKey) continue;
      const maxTouchPoints = [undefined, NO_TOUCH].includes(e.signals.touchSupport) ? 0 : 1;
      const { event } = await identify({ store, body: { components: { touchSupport: { value: { maxTouchPoints } } } }, signals: e.signals, ip: e.ip, ja4: e.ja4,
        ipInfo: e.ipInfo, userAgent: e.userAgent, tokenSecret: 'replay', now: e.timestamp, threshold, wideThreshold: wide });
      if (event.method === 'new') owner.set(event.visitorId, e.visitorId);
      const n = totals[PHONE.test(e.userAgent) ? 'phones' : 'computers'], right = owner.get(event.visitorId) === e.visitorId, before = last.get(e.visitorId);
      n.visits++;
      if (before && e.timestamp - before.timestamp <= 30 * DAY) {
        n.back++;
        if (event.method === 'new') n.missed++;
        else if (right) n.right++;
        else n.wrong++;
        if (event.method === 'new') for (const name of Object.keys(e.signals)) if (Object.hasOwn(before.signals, name) && before.signals[name] !== e.signals[name]) changed.set(name, (changed.get(name) ?? 0) + 1);
      } else { n.first++; if (!right) n.merged++; }
      last.set(e.visitorId, { timestamp: e.timestamp, signals: e.signals });
    }
  } finally { store.close(); }
  return { ...totals, changed: Object.fromEntries([...changed].sort((a, b) => b[1] - a[1])) };
}

if (import.meta.main) {
  const { values: o, positionals: [db] } = parseArgs({ allowPositionals: true, options: {
    days: { type: 'string', default: '90' }, threshold: { type: 'string', default: String(THRESHOLD) }, wide: { type: 'string', default: String(WIDE_THRESHOLD) } } });
  if (!db) throw new Error('usage: node bench/live.mjs visitorprint.db|postgres://... [--days 90] [--threshold 0.8] [--wide 0.95]');
  const pg = /^postgres(ql)?:/.test(db);
  if (!pg) fs.accessSync(db);
  const store = pg ? await openPgStore(db) : openStore(db);
  try {
    const { changed, ...totals } = await replay(events(store, Date.now() - Number(o.days) * DAY), { threshold: Number(o.threshold), wide: Number(o.wide) });
    const pct = (a, b) => b ? (100 * a / b).toFixed(1) + '%' : '-';
    for (const [name, n] of Object.entries(totals)) console.log(`${name}: ${n.visits} visits; back within 30 days ${n.back}: same visitorId ${pct(n.right, n.back)}, another visitor's ${pct(n.wrong, n.back)}, new ${pct(n.missed, n.back)}; first visits ${n.first}: given an existing visitorId ${pct(n.merged, n.first)}`);
    console.log('signals that changed on visits not recognised:', Object.entries(changed).slice(0, 10).map(([name, k]) => name + ' ' + k).join(', ') || 'none');
  } finally { await store.close(); }
}
