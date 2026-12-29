// Real browsers on this PC, without a stored ID (a fresh profile for every visit): which changes and networks keep the visitorId.
// Edge has to be installed; Firefox and WebKit are Playwright's builds (`npx playwright-core install firefox webkit`), Brave comes
// from BRAVE_BIN. A browser that is missing is skipped. The network is the X-Forwarded-For header, behind a trusted proxy.
// Only one PC takes part, so this counts missed matches, not strangers merged. Brave also alters the screen size and the font list in
// some sessions, so its counts differ from run to run.
// Usage: node bench/browsers.mjs   (about 8 minutes with all four)
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { chromium, firefox, webkit } from 'playwright-core';
import { createServer } from '../src/server.js';
import { openStore } from '../src/store.js';

const fx = name => readFileSync(new URL('../test/fixtures/' + name, import.meta.url));
const HOME = '203.0.113.7';
const NETWORKS = { 'same address': HOME, 'same /24': '203.0.113.90', 'other network': '198.51.100.7' };
const CHANGES = {
  'nothing': {}, 'time zone': { timezoneId: 'Asia/Tokyo' }, 'language': { locale: 'ja-JP' }, 'time zone and language': { timezoneId: 'Europe/Paris', locale: 'fr-FR' },
  'window': { viewport: { width: 1000, height: 700 } }, 'monitor': { viewport: { width: 1920, height: 1080 }, screen: { width: 2560, height: 1440 } }, 'zoom 150%': { deviceScaleFactor: 1.5 },
  'dark mode': { colorScheme: 'dark' }, 'reduced motion': { reducedMotion: 'reduce' }, 'high contrast': { forcedColors: 'active' }, 'touch screen': { hasTouch: true },
  'time zone, language and window': { timezoneId: 'America/New_York', locale: 'en-GB', viewport: { width: 1100, height: 800 } },
};
const BROWSERS = { Edge: [chromium, { channel: 'msedge' }], Firefox: [firefox, {}], WebKit: [webkit, {}] };
if (process.env.BRAVE_BIN) BROWSERS.Brave = [chromium, { executablePath: process.env.BRAVE_BIN }];

async function withServer(work) {
  const store = openStore(':memory:');
  const secret = crypto.randomUUID();
  const app = createServer({ store, tokenSecret: secret, apiKey: secret, tls: { key: fx('test-key.pem'), cert: fx('test-cert.pem') }, trustProxy: 1, geo: () => ({ asn: 64500 }), rateLimit: 0 });
  try {
    const { port } = await app.listen(0, '127.0.0.1');
    // Brave draws its noise per profile and session, so every visit is a new profile on disk.
    return await work(async ([type, launch], options, ip) => {
      const profile = mkdtempSync(join(tmpdir(), 'visitorprint-bench-'));
      try {
        const context = await type.launchPersistentContext(profile, { headless: true, ignoreHTTPSErrors: true, extraHTTPHeaders: { 'x-forwarded-for': ip }, ...launch, ...options });
        try {
          const page = await context.newPage();
          await page.goto(`https://localhost:${port}/`);
          await page.waitForFunction(() => window.__fp, null, { timeout: 30000 });
          const result = await page.evaluate(() => ({ ...window.__fp, ms: performance.now() }));
          if (result.error) throw new Error(result.error);
          return { ...result, event: await store.getEvent(result.requestId) };
        } finally { await context.close(); }
      } finally { rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 }); }
    });
  } finally { await app.close(); store.close(); }
}

const ids = await withServer(async visit => {
  const ids = {};
  for (const [name, browser] of Object.entries(BROWSERS)) {
    try { ids[name] = (await visit(browser, {}, HOME)).visitorId; } catch (error) {
      if (!/Executable doesn't exist|is not found at/.test(error.message)) throw error;
      console.log(name + ': not installed, skipped');
      delete BROWSERS[name];
    }
  }
  return ids;
});
console.log(`${Object.keys(ids).length} browsers at one address got ${new Set(Object.values(ids)).size} visitorIds`);

for (const [name, browser] of Object.entries(BROWSERS)) {
  const kept = Object.fromEntries(Object.keys(NETWORKS).map(network => [network, 0])), lost = [], ms = [];
  for (const [network, ip] of Object.entries(NETWORKS)) for (const [change, options] of Object.entries(CHANGES)) await withServer(async visit => {
    const before = await visit(browser, {}, HOME), after = await visit(browser, options, ip);
    ms.push(before.ms, after.ms);
    if (after.visitorId === before.visitorId) return kept[network]++;
    const { signals: a } = before.event, { signals: b } = after.event;
    lost.push(`  not on ${network}, ${change} (changed: ${Object.keys({ ...a, ...b }).filter(key => a[key] !== b[key]).join(', ') || 'nothing'})`);
  });
  const changes = Object.keys(CHANGES).length;
  console.log(`${name}: ${Object.entries(kept).map(([network, n]) => `${network} ${n}/${changes}`).join(', ')}; page open to visitorId ${Math.round(ms.sort((x, y) => x - y)[ms.length >> 1])} ms (median)`);
  for (const text of lost) console.log(text);
}
