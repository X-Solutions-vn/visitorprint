// Every device x change (none, one, two) x network x absence without the stored ID, and a second machine next to the first: how
// often a returning visitor keeps its visitorId and a stranger gets its own. Each case has a store of its own.
// The cases are made up from the Edge fixture and count equally, however rare they are: compare the cells between two versions
// of the code, and take no total as the accuracy on real visitors (bench/fpstalker.mjs, bench/live.mjs).
// Usage: node bench/matrix.mjs [--failed]   (about half a minute; --failed also lists every case that went wrong)
import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import { identify } from '../src/identify.js';
import { openStore } from '../src/store.js';

const fixture = JSON.parse(readFileSync(new URL('../test/fixtures/edge-identify-body.json', import.meta.url), 'utf8'));
const FIXED = Object.fromEntries(Object.entries(fixture.components).map(([name, { value }]) => [name, value]));
const DAY = 86400000;
const chrome = os => `Mozilla/5.0 (${os}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36`;
const WINDOWS = chrome('Windows NT 10.0; Win64; x64');
const ANDROID = chrome('Linux; Android 10; K').replace('Safari', 'Mobile Safari');
const FIREFOX = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:159.0) Gecko/20100101 Firefox/159.0';
const SAFARI = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15';
const IPHONE = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1';
const gpu = rendererUnmasked => ({ webGlBasics: { ...FIXED.webGlBasics, rendererUnmasked } });
const hints = values => ({ userAgentData: { ...FIXED.userAgentData, ...values } });

// What a device sends differently from the fixture; undefined: the browser does not send it.
const firefox = { deviceMemory: undefined, userAgentData: undefined, moreFonts: ['a', 'b'], ua: FIREFOX };
const safari = { ...firefox, canvas: undefined, audio: undefined, platform: 'MacIntel', ...gpu('Apple GPU'), ua: SAFARI };
const touch = { touchSupport: { maxTouchPoints: 5, touchEvent: true, touchStart: true }, screenResolution: undefined, moreFonts: undefined };
export const COMPUTERS = {
  'Windows, Edge': { moreFonts: ['a', 'b'], ua: fixture.botd.userAgent.value },
  'Windows, Chrome, Intel': { moreFonts: ['a'], ...gpu('ANGLE (Intel, Intel(R) UHD Graphics 620 (0x00005917) Direct3D11 vs_5_0 ps_5_0, D3D11)'), deviceMemory: 8,
    hardwareConcurrency: 8, ...hints({ brands: ['Google Chrome'] }), ua: WINDOWS },
  'Mac, Chrome': { moreFonts: ['m'], platform: 'MacIntel', ...gpu('ANGLE (Apple, ANGLE Metal Renderer: Apple M3, Unspecified Version)'),
    ...hints({ platform: 'macOS', platformVersion: '15.5.0', architecture: 'arm' }), ua: chrome('Macintosh; Intel Mac OS X 10_15_7') },
  'Linux, Chrome': { moreFonts: ['l'], platform: 'Linux x86_64', ...gpu('ANGLE (Intel, Mesa Intel(R) UHD Graphics 620 (KBL GT2), OpenGL 4.6 (Core Profile) Mesa 23.1.4)'),
    ...hints({ platform: 'Linux', platformVersion: '6.8.0' }), ua: chrome('X11; Linux x86_64') },
  'Windows, Firefox': firefox,
  'Windows, Brave': { moreFonts: ['a'], ...hints({ brands: ['Brave'] }), ua: WINDOWS, brave: true },
  'Mac, Safari': safari,
};
export const PHONES = {
  'Android, Chrome': { ...touch, platform: 'Linux armv81', deviceMemory: 6, phoneScreen: [393, 2.75], ...hints({ platform: 'Android', mobile: true, platformVersion: '13.0.0' }),
    ...gpu('ANGLE (ARM, Vulkan 1.1.97 (Mali-G76 MC4 (0x72110000)), ARM-26.0.0)'), ua: ANDROID },
  'iPhone, Safari': { ...safari, ...touch, platform: 'iPhone', phoneScreen: [402, 3], ua: IPHONE },
  'iPad, Safari': { ...safari, ...touch },
};

// What one person does to one machine. needs: a signal the device must send; computer: not on phones.
const japanese = { languages: [['ja-JP']], dateTimeLocale: 'ja-JP' };
const monitor = { screenResolution: [1080, 2400], screenFrame: [1, 1, 1, 1] };
const CHANGES = {
  'browser update: canvas': { needs: 'canvas', set: { canvas: 'new' } },
  'browser update: audio': { needs: 'audio', set: { audio: 1 } },
  'browser update: font drawing': { set: { fontPreferences: 1 } },
  'TLS changed': { set: { ja4: 't13d1717h2_5b57614c22b0_3d5424432f57' } },
  'system update': { needs: 'userAgentData', set: device => ({ userAgentData: { ...device.userAgentData, platformVersion: '99.0.0' } }) },
  'graphics driver': { computer: true, set: ({ webGlBasics }) => ({ webGlExtensions: 'new',
    webGlBasics: { ...webGlBasics, rendererUnmasked: webGlBasics.rendererUnmasked.replace(/\)$/, '-32.0.15.6614)').replace('Mesa 23.1.4', 'Mesa 24.2.1') } }) },
  'monitor': { computer: true, set: monitor },
  'zoom': { computer: true, set: { fontPreferences: 2, screenResolution: [800, 1422] } },
  'time zone': { set: { timezone: 'Asia/Tokyo' } },
  'language': { set: japanese },
  'dark mode, contrast, reduced motion': { set: { contrast: 1, forcedColors: true, reducedMotion: true } },
  'Office installed': { computer: true, set: { fonts: ['x'], moreFonts: ['x', 'y'] } },
  'one font installed': { computer: true, set: { moreFonts: ['a', 'b', 'z'] } },
  'ad blocker': { set: { domBlockers: ['easylist'] } },
  'PDF viewer off': { computer: true, set: { plugins: [], pdfViewerEnabled: false } },
  'canvas blocked': { needs: 'canvas', set: { canvas: undefined } },
  'canvas noise': { needs: 'canvas', set: { canvas: 'noise', noise: 40 } },
  'WebGL off': { set: { webGlBasics: undefined, webGlExtensions: undefined } },
};
// How a second machine of the same model differs: its owner's software and habits. Then other hardware.
const HABITS = {
  'fonts': { computer: true, set: { fonts: ['q'], moreFonts: ['q'] } },
  'additional fonts': { computer: true, set: { moreFonts: ['q'] } },
  'screen': { computer: true, set: monitor },
  'time zone': { set: { timezone: 'Asia/Tokyo' } },
  'language': { set: japanese },
  'settings': { set: { contrast: 1, reducedMotion: true, plugins: [] } },
};
const HARDWARE = {
  'other memory': { needs: 'deviceMemory', set: { deviceMemory: 4 } },
  'other core count': { set: { hardwareConcurrency: 6 } },
  'other graphics card': { computer: true, set: { ...gpu('ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 (0x00002503) Direct3D11 vs_5_0 ps_5_0, D3D11)'), webGlExtensions: 'other' } },
  'other graphics card and canvas': { computer: true, needs: 'canvas', set: { ...gpu('ANGLE (AMD, AMD Radeon RX 7600 (0x00007480) Direct3D11 vs_5_0 ps_5_0, D3D11)'), webGlExtensions: 'other', canvas: 'other' } },
  'other phone size': { needs: 'phoneScreen', set: { phoneScreen: [360, 3] } },
};
const NETWORKS = { 'same address': {}, 'same /24': { ip: '203.0.113.90' }, 'other network': { ip: '198.51.100.7' }, 'other provider': { ip: '192.0.2.7', asn: 9009 } };
const ABSENCES = [1, 20, 45];

let session = 0;
// Do two visits of a store of their own get one visitorId? gap: days between them.
async function joined(first, second, gap) {
  const store = openStore(':memory:'), ids = [];
  try {
    for (const [i, { ip = '203.0.113.7', asn = 64500, ja4 = 't13d1516h2_8daaf6152771_cca3cc876f32', ua, noise = 0, brave, ...signals }] of [first, second].entries()) {
      session++;
      // Brave changes these in every session.
      if (brave) Object.assign(signals, { canvas: session, audio: session, plugins: [session], hardwareConcurrency: 2 + session % 6, deviceMemory: 2 ** (session % 4) });
      const components = Object.fromEntries(Object.entries({ ...FIXED, ...signals }).filter(([, value]) => value !== undefined).map(([name, value]) => [name, { value }]));
      const body = { ...fixture, components, checks: { canvasNoise: brave ? 160 : noise } };
      ids.push((await identify({ store, body, ip, ja4, ipInfo: { asn }, userAgent: ua, tokenSecret: 'matrix', now: 1.7e12 + i * gap * DAY })).event.visitorId);
    }
  } finally { store.close(); }
  return ids[0] === ids[1];
}

// One row per case: ok is whether the returning visitor kept its visitorId (stranger null) or the stranger (model: same or other) got its own.
export async function* matrix(devices = { ...COMPUTERS, ...PHONES }) {
  for (const [name, device] of Object.entries(devices)) {
    const phone = Object.hasOwn(PHONES, name), sent = { ...FIXED, ...device };
    const usable = list => Object.entries(list).filter(([, c]) => !(c.computer && phone) && (!c.needs || sent[c.needs] !== undefined))
      .map(([change, { set }]) => ({ changes: [change], set: typeof set === 'function' ? set(sent) : set }));
    const join = (a, b) => ({ changes: [...a.changes, ...b.changes], set: { ...a.set, ...b.set } });
    const clash = (a, b) => Object.keys(a.set).some(key => Object.hasOwn(b.set, key));
    const pairs = list => list.flatMap((a, i) => list.slice(i + 1).filter(b => !clash(a, b)).map(b => join(a, b)));
    const none = { changes: [], set: {} };

    const one = usable(CHANGES);
    for (const { changes, set } of [none, ...one, ...pairs(one)]) for (const [network, at] of Object.entries(NETWORKS)) for (const gap of ABSENCES) {
      yield { device: name, phone, stranger: null, changes, network, gap, ok: await joined(device, { ...device, ...set, ...at }, gap) };
    }
    const habits = usable(HABITS);
    const owners = habits.reduce((sets, habit) => [...sets, ...sets.filter(s => !clash(s, habit)).map(s => join(s, habit))], [none]);
    // Safari names every graphics card "Apple GPU".
    const hardware = usable(HARDWARE).filter(({ set }) => !(set.webGlBasics && name === 'Mac, Safari'));
    const machines = [...owners.map(o => ({ ...o, stranger: 'same' })), ...hardware.flatMap(h => [none, ...habits].map(o => ({ ...join(h, o), stranger: 'other' })))];
    for (const { stranger, changes, set } of machines) for (const [network, at] of Object.entries(NETWORKS)) {
      yield { device: name, phone, stranger, changes, network, gap: 1, ok: !await joined(device, { ...device, ...set, ...at }, 1) };
    }
  }
}

if (import.meta.main) {
  const { values: { failed } } = parseArgs({ options: { failed: { type: 'boolean', default: false } } });
  const rows = await Array.fromAsync(matrix());
  const line = (label, list) => console.log('  ' + label.padEnd(38) + Object.keys(NETWORKS).map(network => {
    const cell = list.filter(r => r.network === network);
    return (cell.length ? cell.filter(r => r.ok).length + '/' + cell.length : '-').padStart(16);
  }).join(''));
  const head = title => console.log('\n' + title.padEnd(40) + Object.keys(NETWORKS).map(network => network.padStart(16)).join(''));
  const back = rows.filter(r => !r.stranger), strangers = rows.filter(r => r.stranger);

  console.log(rows.length + ' cases, none with a stored ID');
  head('Returning visitor keeps its visitorId');
  for (const phone of [false, true]) for (const n of [0, 1, 2]) line(`${phone ? 'phone' : 'computer'}, ${n} changed, 1 day`, back.filter(r => r.phone === phone && r.changes.length === n && r.gap === 1));
  for (const gap of ABSENCES.slice(1)) for (const n of [0, 1, 2]) line(`computer, ${n} changed, ${gap} days`, back.filter(r => !r.phone && r.changes.length === n && r.gap === gap));
  head('Stranger gets its own visitorId');
  for (const phone of [false, true]) for (const model of ['same', 'other']) line(`${phone ? 'phone' : 'computer'}, ${model} model`, strangers.filter(r => r.phone === phone && r.stranger === model));
  head('Computers after 1 day, by the change');
  for (const change of ['', ...Object.keys(CHANGES)]) line(change || 'nothing', back.filter(r => !r.phone && r.gap === 1 && r.changes.length < 2 && (r.changes[0] ?? '') === change));
  head('At most one change, 1 day, by device');
  for (const device of Object.keys({ ...COMPUTERS, ...PHONES })) line(device, back.filter(r => r.device === device && r.gap === 1 && r.changes.length < 2));
  if (failed) for (const r of rows) if (!r.ok) console.log(`${r.stranger ? 'stranger merged, ' + r.stranger + ' model' : 'not recognised'} | ${r.device} | ${r.network} | ${r.gap} days | ${r.changes.join(' + ') || 'nothing'}`);
}
