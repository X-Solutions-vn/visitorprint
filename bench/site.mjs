// A made-up site: 3,300 machines with known owners visit for 60 days (about 64,500 visits) from homes, offices, a computer room
// and a mobile carrier, lose their stored ID now and then, update their browser and install fonts. It shows what bench/matrix.mjs
// cannot: a machine merged on its first visit keeps the wrong visitorId in its token, so its later visits are wrong as well.
// How many machines share a model or an address is an assumption, so compare the groups and two versions of the code; the shares
// are not those of a real site (bench/live.mjs measures one).
// Usage: node bench/site.mjs [--lost 0.2] [--seed 1] [--carrier 64]
// lost: share of visits that come without the stored ID; carrier: addresses the carrier's phones share, another one each visit
import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { identify } from '../src/identify.js';
import { openStore } from '../src/store.js';

const { components: FIXED } = JSON.parse(readFileSync(new URL('../test/fixtures/edge-identify-body.json', import.meta.url), 'utf8'));
const DAY = 86400000;
const chrome = os => `Mozilla/5.0 (${os}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36`;
const WINDOWS = chrome('Windows NT 10.0; Win64; x64');
const CHROMIUM = 't13d1516h2_8daaf6152771_cca3cc876f32', APPLE = 't13d2014h2_a09f3c656075_14788d8d241b';
// [User-Agent, JA4]
const BROWSERS = {
  chrome: [WINDOWS, CHROMIUM], edge: [WINDOWS + ' Edg/159.0.0.0', CHROMIUM], brave: [WINDOWS, CHROMIUM],
  android: [chrome('Linux; Android 10; K').replace('Safari', 'Mobile Safari'), CHROMIUM],
  firefox: ['Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:159.0) Gecko/20100101 Firefox/159.0', 't13d1717h2_5b57614c22b0_3d5424432f57'],
  safari: ['Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15', APPLE],
  iphone: ['Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1', APPLE],
};
const SCREENS = [[720, 1280], [1080, 1920], [1440, 2560], [768, 1366], [1200, 1920], [2160, 3840]];
const IPHONES = [[402, 3], [390, 3], [440, 3], [430, 3], [393, 3], [375, 3]];

// mulberry32: the same seed gives the same site.
function random(seed) {
  return () => {
    seed = seed + 0x6D2B79F5 | 0;
    let t = Math.imul(seed ^ seed >>> 15, 1 | seed);
    t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t;
    return ((t ^ t >>> 14) >>> 0) / 4294967296;
  };
}

// scale: share of the machines to simulate. Per group: back = visits by a machine seen before, of them right = its own visitorId,
// wrong = another machine's, missed = a new one; merged = first visits given the visitorId of another machine.
export async function simulate({ lost = 0.2, seed = 1, carrier = 64, scale = 1 } = {}) {
  const rnd = random(seed * 7919), int = n => Math.floor(rnd() * n), pick = list => list[int(list.length)];
  // A few models are common, most are rare: model i is 1 / (i + 1) as common as the first.
  const model = n => {
    let r = rnd() * Array.from({ length: n }, (_, i) => 1 / (i + 1)).reduce((a, b) => a + b);
    for (let i = 0; i < n; i++) if ((r -= 1 / (i + 1)) <= 0) return i;
    return n - 1;
  };
  let networks = 0, sessions = 0;
  const address = asn => { const n = networks++; return { ip: `${11 + (n >> 16)}.${n >> 8 & 255}.${n & 255}.${1 + int(250)}`, asn }; };
  const home = () => address(1 + int(4));
  const times = (n, make) => { for (let i = 0; i < n; i++) make(i); };

  const machines = [];
  const computer = (group, browser, model, home, own = {}) => machines.push({ group, browser, model, home, screen: pick(SCREENS),
    apps: Array.from({ length: 8 }, (_, i) => rnd() < 0.3 && 'app' + i).filter(Boolean), language: rnd() < 0.8 ? 'vi' : 'en-US', ...own });
  const phone = (group, home) => { const browser = rnd() < 0.5 ? 'iphone' : 'android'; machines.push({ group, browser, model: model(browser === 'iphone' ? 12 : 150), home, language: 'vi' }); };
  const browser = () => { const r = rnd(); return r < 0.7 ? 'chrome' : r < 0.9 ? 'edge' : 'firefox'; };
  times(500 * scale, () => { const at = home(); times(2, () => computer('home PCs, 2 per address', browser(), model(300), at)); });
  times(300 * scale, () => computer('laptops, 40% of visits elsewhere', browser(), model(300), home(), { travels: 0.4 }));
  times(5, h => { const at = home(); times(60 * scale, () => computer('office, 60 PCs of 6 models', 'chrome', 400 + h * 6 + int(6), at)); });
  times(5, h => { const at = home(); times(40 * scale, () => computer('computer room, 40 equal PCs', 'chrome', 500 + h, at, { apps: ['app1'], screen: SCREENS[1], language: 'vi' })); });
  times(150 * scale, () => computer('Brave, 1 per address', 'brave', model(300), home()));
  times(150 * scale, () => computer('Mac Safari, 1 per address', 'safari', 600 + model(12), home()));
  times(300 * scale, () => { const at = home(); times(2, () => phone('phones on home Wi-Fi', at)); });
  const shared = Array.from({ length: carrier }, () => address(9));
  times(600 * scale, () => phone('phones on mobile data', null));

  function visit(m, t) {
    const isPhone = !m.screen, apple = m.browser === 'safari' || m.browser === 'iphone', chromium = !apple && m.browser !== 'firefox', brave = m.browser === 'brave' && ++sessions;
    // Measured on six Chrome versions: an update changed the audio at one of them, the canvas at another. Here one of each.
    const updated = day => t > (day + m.id % 7) * DAY ? 1 : 0;
    const signals = {
      canvas: apple ? undefined : `${m.browser} ${m.model} ${updated(38)}`, audio: apple ? undefined : (chromium ? 124 : 35) + updated(15),
      webGlBasics: { ...FIXED.webGlBasics.value, rendererUnmasked: apple ? 'Apple GPU' : isPhone ? `ANGLE (Qualcomm, Adreno (TM) ${600 + m.model % 20})`
        : `ANGLE (NVIDIA, NVIDIA GeForce RTX ${2000 + m.model % 40} (0x0000${1000 + m.model % 40}) Direct3D11 vs_5_0 ps_5_0, D3D11)` },
      webGlExtensions: apple ? 'apple' : m.model % 40, fontPreferences: apple ? 'apple' : m.browser + m.model % (isPhone ? 5 : 3),
      hardwareConcurrency: apple ? 8 : [4, 8, 12, 16][m.model % 4], deviceMemory: chromium ? [8, 16, 32, 4][m.model % 4] : undefined,
      languages: [[m.language]], dateTimeLocale: m.language, timezone: 'Asia/Saigon', platform: { iphone: 'iPhone', safari: 'MacIntel', android: 'Linux armv81' }[m.browser] ?? 'Win32',
      userAgentData: chromium ? { ...FIXED.userAgentData.value, brands: [m.browser === 'brave' ? 'Brave' : m.browser], platform: isPhone ? 'Android' : 'Windows',
        platformVersion: isPhone ? String(12 + m.model % 4) : ['15.0.0', '19.0.0'][m.model % 2], mobile: isPhone } : undefined,
      ...isPhone
        ? { touchSupport: { maxTouchPoints: 5, touchEvent: true, touchStart: true }, screenResolution: undefined, screenFrame: undefined, fonts: [],
          phoneScreen: apple ? IPHONES[m.model % 6] : [360 + m.model % 12 * 5, 2.5 + m.model % 4 * 0.25] }
        : { screenResolution: apple ? undefined : m.screen, fonts: ['base', ...m.apps.filter(app => app < 'app3')], moreFonts: ['more', ...m.apps] },
      // Brave changes these in every session.
      ...brave && { canvas: sessions, audio: sessions, plugins: [sessions], hardwareConcurrency: 2 + int(8), deviceMemory: pick([1, 2, 4, 8]) },
    };
    const values = { ...Object.fromEntries(Object.entries(FIXED).map(([name, { value }]) => [name, value])), ...signals };
    return { components: Object.fromEntries(Object.entries(values).filter(([, value]) => value !== undefined).map(([name, value]) => [name, { value }])),
      checks: { canvasNoise: brave ? 160 : 0 } };
  }

  const visits = [];
  machines.forEach((m, id) => { m.id = id; for (let t = rnd() * 6 * DAY; t < 60 * DAY; t += (0.05 - Math.log(1 - rnd()) * 3) * DAY) visits.push({ t, m }); });
  visits.sort((a, b) => a.t - b.t);
  const store = openStore(':memory:'), owner = new Map(), tokens = new Map(), groups = {};
  try {
    for (const { t, m } of visits) {
      if (m.screen && rnd() < 0.01) m.apps = [...new Set([...m.apps, 'app' + int(8)])].sort();
      if (m.screen && rnd() < 0.01) m.screen = pick(SCREENS);
      const at = !m.home ? pick(shared) : m.travels && rnd() < m.travels ? home() : m.home;
      const token = tokens.get(m.id), [userAgent, ja4] = BROWSERS[m.browser];
      const { event, visitorToken } = await identify({ store, body: visit(m, t), ip: at.ip, ipInfo: { asn: at.asn }, ja4, userAgent, tokenSecret: 'site', now: 1.7e12 + t,
        cookieToken: token && rnd() >= lost ? token : null });
      tokens.set(m.id, visitorToken);
      if (event.method === 'new') owner.set(event.visitorId, m.id);
      const right = owner.get(event.visitorId) === m.id;
      const n = groups[m.group] ??= { machines: 0, visits: 0, back: 0, right: 0, wrong: 0, missed: 0, merged: 0 };
      n.visits++;
      if (token) {
        n.back++;
        if (event.method === 'new') n.missed++;
        else if (right) n.right++;
        else n.wrong++;
      } else { n.machines++; if (!right) n.merged++; }
    }
  } finally { store.close(); }
  return groups;
}

if (import.meta.main) {
  const { values: o } = parseArgs({ options: { lost: { type: 'string', default: '0.2' }, seed: { type: 'string', default: '1' }, carrier: { type: 'string', default: '64' } } });
  const groups = await simulate({ lost: Number(o.lost), seed: Number(o.seed), carrier: Number(o.carrier) });
  const pct = (a, b) => (100 * a / b).toFixed(1).padStart(6) + '%';
  console.log(`stored ID lost on ${o.lost * 100}% of visits, seed ${o.seed}, ${o.carrier} carrier addresses; shares of the visits by a machine seen before`);
  console.log('group'.padEnd(34) + 'machines  visits  own visitorId  another\'s     new  first visits merged');
  for (const [group, n] of Object.entries(groups).sort()) {
    console.log(group.padEnd(34) + String(n.machines).padStart(8) + String(n.visits).padStart(8) + pct(n.right, n.back).padStart(15) + pct(n.wrong, n.back).padStart(11) + pct(n.missed, n.back).padStart(8) + pct(n.merged, n.machines).padStart(21));
  }
}
