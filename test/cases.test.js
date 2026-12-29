// What happens to a visitor without its stored ID, one line per situation. A visit lists what differs from the Edge fixture
// (undefined: the browser does not send it) and where it comes from: ip, asn, ja4, ua, gap (days since the previous visit,
// 1 by default), token (the visit still has its stored ID). The last visit is compared with the first.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { identify } from '../src/identify.js';
import { openStore } from '../src/store.js';

const fixture = JSON.parse(fs.readFileSync(new URL('./fixtures/edge-identify-body.json', import.meta.url)));
const EDGE = fixture.botd.userAgent.value;
const HOME = '203.0.113.7', NEIGHBOUR = '203.0.113.90', AWAY = '198.51.100.7';
const chrome = os => `Mozilla/5.0 (${os}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36`;
const LINUX = chrome('X11; Linux x86_64'), CHROMEBOOK = chrome('X11; CrOS x86_64 14541.0.0');
const ANDROID = chrome('Linux; Android 10; K').replace('Safari', 'Mobile Safari');
const FIREFOX = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:159.0) Gecko/20100101 Firefox/159.0';
const SAFARI = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15';
const IPHONE = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1';

const gpu = rendererUnmasked => ({ webGlBasics: { ...fixture.components.webGlBasics.value, rendererUnmasked } });
const windowsGpu = (name, driver = '') => gpu(`ANGLE (${name.split(' ')[0]}, ${name} Direct3D11 vs_5_0 ps_5_0, D3D11${driver})`);
const linuxIntel = mesa => gpu(`ANGLE (Intel, Mesa Intel(R) UHD Graphics 620 (KBL GT2), OpenGL 4.6 (Core Profile) Mesa ${mesa})`);
const linuxNvidia = (vulkan, driver) => gpu(`ANGLE (NVIDIA, Vulkan ${vulkan} (NVIDIA NVIDIA GeForce RTX 4070 (0x00002786)), NVIDIA-${driver})`);
const hints = values => ({ userAgentData: { ...fixture.components.userAgentData.value, ...values } });
const os = platformVersion => hints({ platformVersion });

const update = { canvas: 'new', audio: 1 };
const monitor = { screenResolution: [1080, 2400], screenFrame: [1, 1, 1, 1] };
const trip = { timezone: 'Asia/Tokyo' }, japanese = { languages: [['ja-JP']], dateTimeLocale: 'ja-JP' };
const office = { fonts: ['x'], moreFonts: ['x'] };
// The fixture has an NVIDIA card; this is the processor's own graphics of the same PC.
const secondCard = { ...windowsGpu('Intel Intel(R) UHD Graphics 770 (0x00004680)'), webGlExtensions: 'second', canvas: 'second' };
const software = { ...gpu('ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)'), webGlExtensions: 'software', canvas: 'software' };
const firefox = { deviceMemory: undefined, userAgentData: undefined, ua: FIREFOX };
const safari = { ...firefox, canvas: undefined, audio: undefined, platform: 'MacIntel', ...gpu('Apple GPU'), ua: SAFARI };
// Brave changes these signals in every session.
const brave = n => ({ ...hints({ brands: ['Brave'] }), canvas: n, audio: n, plugins: [n], hardwareConcurrency: 2 + n, deviceMemory: n });
const touch = { touchSupport: { maxTouchPoints: 5, touchEvent: true, touchStart: true }, screenResolution: undefined };
const android = { ...touch, platform: 'Linux armv81', deviceMemory: 6, phoneScreen: [393, 2.75], ...gpu('ANGLE (ARM, Vulkan 1.1.97 (Mali-G76 MC4 (0x72110000)), ARM-26.0.0)'), ua: ANDROID };
const iphone = { ...safari, ...touch, platform: 'iPhone', phoneScreen: [402, 3], ua: IPHONE };
const emulated = { ...touch, screenResolution: [915, 412], screenFrame: [0, 0, 0, 0], phoneScreen: [412, 2.625], moreFonts: undefined, fontPreferences: 1, ...hints({ mobile: true, platform: 'Android', platformVersion: '13' }), ua: ANDROID };
const ipad = { ...safari, ...touch };
const v6 = host => ({ ip: '2001:db8:1:2::' + host });
const noNetwork = { ja4: null, asn: null };

const RETURNS = {
  'nothing changed': [{}, {}],
  'another address of the same /24': [{}, { ip: NEIGHBOUR }],
  'another network': [{}, { ip: AWAY }],
  'home, office, home': [{}, { ip: AWAY }, {}],
  'IPv6: another address of the /64': [v6(5), v6(9)],
  'IPv6: another /64 of the provider': [v6(5), { ip: '2001:db8:1:3::9' }],
  'IPv4, then IPv6': [{}, v6(5)],
  'IPv4 written as IPv6': [{ ip: '::ffff:' + HOME }, { canvas: 'new', ip: '::ffff:' + HOME }],
  'VPN: another provider': [{}, { ip: AWAY, asn: 9009 }],
  'browser update: canvas': [{}, { canvas: 'new' }],
  'browser update: canvas and audio': [{}, update],
  'browser update at another address of the /24': [{}, { ...update, ip: NEIGHBOUR }],
  'browser and Windows update': [{}, { ...update, ...os('20.0.0') }],
  'browser update and a monitor': [{}, { ...update, ...monitor }],
  'two updates in a row': [{}, { audio: 1 }, { canvas: 'new', audio: 1 }, { canvas: 'newer', audio: 2 }],
  'TLS changed': [{}, { ja4: 't13d1517h2_8daaf6152771_cb7bf5808d99' }],
  'other TLS cipher list': [{}, { ja4: 't13d1717h2_5b57614c22b0_3d5424432f57' }],
  'behind a proxy: no JA4': [{}, { ja4: null }],
  'Windows update': [{}, os('20.0.0')],
  'Windows 10 upgraded to 11': [os('10.0.0'), os('15.0.0')],
  'graphics driver: extensions and canvas': [{}, { webGlExtensions: 'new', canvas: 'new' }],
  'graphics driver: renderer text': [{}, { ...windowsGpu('NVIDIA NVIDIA GeForce RTX 4070 Ti SUPER (0x00002705)', '-32.0.15.6614'), webGlExtensions: 'new' }],
  'graphics driver, another network': [{}, { ...windowsGpu('NVIDIA NVIDIA GeForce RTX 4070 Ti SUPER (0x00002705)', '-32.0.15.6614'), ip: AWAY }],
  'Linux: Mesa update': [{ ...linuxIntel('23.1.4'), ua: LINUX }, { ...linuxIntel('24.2.1'), ua: LINUX }],
  'Linux: NVIDIA driver update': [{ ...linuxNvidia('1.3.277', '555.42.2'), ua: LINUX }, { ...linuxNvidia('1.3.289', '560.35.3'), canvas: 'new', ua: LINUX }],
  'Chromebook update': [{ ...linuxIntel('23.1.4'), ua: CHROMEBOOK }, { ...linuxIntel('24.2.1'), ...update, ua: CHROMEBOOK }],
  'second graphics card, never seen on it': [{}, secondCard],
  'second graphics card, back on the first': [{}, { ...secondCard, token: true }, {}],
  'second graphics card for five visits, back on the first': [{}, ...Array(5).fill({ ...secondCard, token: true }), {}],
  'second graphics card for five visits, first on another network': [{}, ...Array(5).fill({ ...secondCard, token: true }), { ip: AWAY }],
  'graphics driver crashed: software rendering': [{}, software],
  'WebGL off': [{}, { webGlBasics: undefined, webGlExtensions: undefined }],
  'canvas blocked': [{}, { canvas: undefined }],
  'audio blocked': [{}, { audio: undefined }],
  'monitor': [{}, { ...monitor, colorGamut: 'p3', hdr: true }],
  'docking station at the office': [{}, { ...monitor, ip: AWAY }],
  'monitor at another address of the /24': [{}, { ...monitor, ip: NEIGHBOUR }],
  'monitor and another time zone': [{}, { ...monitor, ...trip }],
  'monitor and fonts for five visits, then neither': [{}, ...Array(5).fill({ ...monitor, ...office, token: true }), trip],
  'zoom': [{}, { fontPreferences: 1, screenResolution: 1 }],
  'zoom at another address of the /24': [{}, { fontPreferences: 1, screenResolution: 1, ip: NEIGHBOUR }],
  'font size': [{}, { fontPreferences: 1 }],
  'dark mode, contrast, reduced motion': [{}, { contrast: 1, forcedColors: true, reducedMotion: true }],
  'another language': [{}, japanese],
  'another language and time zone': [{}, { ...trip, ...japanese }],
  'time zone, language and window': [{}, { ...trip, ...japanese, ...monitor }],
  'back home with the stored ID from a trip': [{}, { ...trip, ip: AWAY, token: true }, {}],
  'Office installed': [{}, office],
  'private window that hides fonts, another network': [{}, { fonts: [], ip: AWAY }],
  'one small program with a font installed': [{ moreFonts: ['a'] }, { moreFonts: ['a', 'b'] }],
  'Office installed and a monitor': [{}, { ...office, ...monitor }],
  'PDF viewer off': [{}, { plugins: [], pdfViewerEnabled: false }],
  'ad blocker': [{}, { domBlockers: ['easylist'] }],
  'last visit stored before moreFonts existed': [{}, { moreFonts: ['a'] }],
  'last visit stored before moreFonts existed, another network': [{}, { moreFonts: ['a'], ip: AWAY }],
  'back after 20 days': [{}, { gap: 20 }],
  'back after 80 days': [{}, { gap: 80 }],
  'back after 80 days with a monitor': [{}, { ...monitor, gap: 80 }],
  'back after 40 days with a browser update': [{}, { canvas: 'new', gap: 40 }],
  'two PCs of one model, each back at its own address': [{}, { ...office, ...monitor, ip: NEIGHBOUR }, { ip: NEIGHBOUR, token: true }, {}],
  'Firefox: nothing changed': [firefox, firefox],
  'Firefox: update': [firefox, { ...firefox, canvas: 'new' }],
  'Firefox: private window reports two cores': [firefox, { ...firefox, hardwareConcurrency: 2 }],
  'Firefox: fingerprinting protection': [firefox, { ...firefox, hardwareConcurrency: 2, screenResolution: 1, fonts: ['x'] }],
  'Brave: new session': [brave(1), brave(2)],
  'Brave: new session, another language': [brave(1), { ...brave(2), ...japanese }],
  'Mac Safari: private window': [safari, safari],
  'Mac Safari: monitor': [safari, { ...safari, ...monitor }],
  'Android: nothing changed': [android, android],
  'Android: browser update': [android, { ...android, ...update }],
  'Android: system update with another graphics driver': [android, { ...android, ...gpu('ANGLE (ARM, Vulkan 1.3.231 (Mali-G76 MC4 (0x72110000)), ARM-38.1.0)') }],
  'Android: back after 20 days': [android, { ...android, gap: 20 }],
  'iPhone: private tab': [iphone, iphone],
  'iPhone: another language': [iphone, { ...iphone, ...japanese }],
  'iPhone: trip with the stored ID, back home without it': [iphone, { ...iphone, ...trip, ip: AWAY, token: true }, iphone],
  'iPad': [ipad, ipad],
  'second graphics card for five visits, then the first in another time zone': [{}, ...Array(5).fill({ ...secondCard, token: true }), trip],
  'phone emulation in the developer tools': [{}, { ...emulated }],
  'back after 100 days, events kept longer than 90 days': [{}, { gap: 100 }],
};

const STRANGERS = {
  'another browser on the PC': [{}, firefox],
  'Brave and Chrome on one PC': [brave(1), hints({ brands: ['Google Chrome'] })],
  'another graphics card': [{}, { ...windowsGpu('NVIDIA NVIDIA GeForce RTX 3060 (0x00002503)'), ip: NEIGHBOUR }],
  'another graphics card at one address': [{}, windowsGpu('NVIDIA NVIDIA GeForce RTX 3060 (0x00002503)')],
  'integrated graphics of two processors at one address': [secondCard, { ...secondCard, ...windowsGpu('Intel Intel(R) UHD Graphics 620 (0x00005917)') }],
  'AMD processors with one graphics name, other chip': [windowsGpu('AMD AMD Radeon(TM) Graphics (0x00001638)'), windowsGpu('AMD AMD Radeon(TM) Graphics (0x0000164E)')],
  'integrated graphics and other fonts at one address': [{}, { ...secondCard, ...office }],
  'integrated graphics and another monitor at one address': [{}, { ...secondCard, ...monitor }],
  'integrated graphics, neighbour': [{}, { ...secondCard, ip: NEIGHBOUR }],
  'other memory': [{}, { deviceMemory: 8, ip: NEIGHBOUR }],
  'other core count': [{}, { hardwareConcurrency: 8, ip: NEIGHBOUR }],
  'other hardware altogether': [{}, { ...secondCard, hardwareConcurrency: 8, deviceMemory: 8, ...monitor, ip: NEIGHBOUR }],
  'Windows 10 PC after a Windows 11 PC': [os('15.0.0'), os('10.0.0')],
  'model, other fonts and screen, neighbour': [{}, { ...office, ...monitor, ip: NEIGHBOUR }],
  'model, other fonts and time zone, neighbour': [{}, { ...office, ...trip, ip: NEIGHBOUR }],
  'model, other zoom and fonts, neighbour': [{}, { fontPreferences: 1, screenResolution: 1, ...office, ip: NEIGHBOUR }],
  'model, other language and screen, neighbour': [{}, { ...japanese, ...monitor, ip: NEIGHBOUR }],
  'model, other fonts and screen, neighbour with IPv4 written as IPv6': [{ ip: '::ffff:' + HOME }, { ...office, ...monitor, ip: '::ffff:' + NEIGHBOUR }],
  'model, other fonts, after 40 days': [{}, { ...office, gap: 40, ip: NEIGHBOUR }],
  'model, other time zone, another network': [{}, { ...trip, ip: AWAY }],
  'model, other moreFonts, another network': [{ moreFonts: ['a'] }, { moreFonts: ['b'], ip: AWAY }],
  'another model at another provider': [{}, { ...secondCard, ...office, ip: AWAY, asn: 7 }],
  'another model, network unknown': [noNetwork, { ...noNetwork, ...office, ip: AWAY }],
  'Firefox: other core count, neighbour': [firefox, { ...firefox, hardwareConcurrency: 8, ip: NEIGHBOUR }],
  'Firefox: other core count, another network': [firefox, { ...firefox, hardwareConcurrency: 8, ip: AWAY }],
  'Brave: another graphics card': [brave(1), { ...brave(2), ...secondCard }],
  'Brave: another network': [brave(1), { ...brave(2), ip: AWAY }],
  'Mac Safari: other screen and time zone, neighbour': [safari, { ...safari, ...monitor, ...trip, ip: NEIGHBOUR }],
  'Mac Safari: another network': [safari, { ...safari, ip: AWAY }],
  'Android: model, neighbour': [android, { ...android, ip: NEIGHBOUR }],
  'Android: model, another network': [android, { ...android, ip: AWAY }],
  'Android: another model at one address': [android, { ...android, phoneScreen: [412, 2.6] }],
  'Android: other memory at one address': [android, { ...android, deviceMemory: 4 }],
  'Android 11 phone after an Android 13 phone': [{ ...android, ...os('13.0.0') }, { ...android, ...os('11.0.0') }],
  'iPhone: another size at one address': [iphone, { ...iphone, phoneScreen: [440, 3] }],
  'iPhone: model, neighbour': [iphone, { ...iphone, ip: NEIGHBOUR }],
  'iPhone and iPad at one address': [iphone, ipad],
  'iPad: model, another network': [ipad, { ...ipad, ip: AWAY }],
  'PC of the same model with other fonts, screen and time zone behind one address': [{}, { ...office, ...monitor, ...trip }],
  'phone emulation on another PC at one address': [{}, { ...emulated, ...windowsGpu('NVIDIA NVIDIA GeForce RTX 3060 (0x00002503)') }],
};

// Known limits: the same person, but the signals do not tell them from a stranger with the same model. Joining these would
// also join strangers. With MATCH_LINKED_ID and a signed-in account all but the HARDWARE ones are recognised (last tests).
const SPLIT = {
  'browser update on another network': [{}, { ...update, ip: AWAY }],
  'browser update that changes only the audio, another network': [{}, { audio: 1, ip: AWAY }],
  'browser update, IPv4 to IPv6': [{}, { canvas: 'new', ...v6(5) }],
  'time zone on another network': [{}, { ...trip, ip: AWAY }],
  'language on another network': [{}, { ...japanese, ip: AWAY }],
  'fonts installed, another network': [{}, { ...office, ip: AWAY }],
  'memory upgrade': [{}, { deviceMemory: 8 }],
  'second graphics card and a monitor': [{}, { ...secondCard, ...monitor }],
  'back after 40 days on another network': [{}, { gap: 40, ip: AWAY }],
  'VPN behind a proxy: no JA4, another provider': [{ ja4: null }, { ja4: null, ip: AWAY, asn: 9009 }],
  'other TLS, another provider': [{}, { ip: AWAY, asn: 7, ja4: 't13d1717h2_5b57614c22b0_3d5424432f57' }],
  'network unknown': [noNetwork, { ...noNetwork, ip: AWAY }],
  'Android: Wi-Fi to mobile data': [android, { ...android, ip: AWAY }],
  'Android: back after 40 days': [android, { ...android, gap: 40 }],
};

// Known limits: two machines that send the same signals from where the first one would be expected.
const MERGED = {
  'PC of the same model with the same software, neighbour': [{}, { ip: NEIGHBOUR }],
  'PC of the same model with the same software at another zoom, neighbour': [{}, { fontPreferences: 1, screenResolution: 1, ip: NEIGHBOUR }],
  'PC of the same model with the same software, another network': [{}, { ip: AWAY }],
  'PC of the same model with another monitor, another network': [{}, { ...monitor, ip: AWAY }],
  'PC of the same model with other fonts of the 50 that FingerprintJS checks, another network': [{}, { fonts: ['x'], ip: AWAY }],
  'phone of the same model behind one address': [android, android],
};

async function sameVisitor(visits, account = undefined) {
  const store = openStore(':memory:');
  try {
    let now = 1.7e12, last = null, first = null;
    for (const { ip = HOME, asn = 64500, ja4 = 't13d1516h2_8daaf6152771_cca3cc876f32', ua = EDGE, gap = 1, token = false, ...components } of visits) {
      now += gap * 86400000;
      const body = structuredClone(fixture);
      for (const [name, value] of Object.entries(components)) if (value === undefined) delete body.components[name]; else body.components[name] = { value };
      if (account) body.linkedId = account;
      last = await identify({ store, body, ip, ja4, ipInfo: { asn }, userAgent: ua, tokenSecret: 's', now, matchLinkedId: !!account, cookieToken: token ? last.visitorToken : null });
      first ??= last.event.visitorId;
    }
    return last.event.visitorId === first;
  } finally { store.close(); }
}

const check = (title, cases, expected, account) => test(title, async () => {
  const other = [];
  for (const [name, visits] of Object.entries(cases)) if (await sameVisitor(visits, account) !== expected) other.push(name);
  assert.deepEqual(other, []);
});
check('returning visitors keep their visitorId', RETURNS, true);
check('strangers get their own visitorId', STRANGERS, false);
check('known limits: returning visitors that get a new visitorId', SPLIT, false);
check('known limits: strangers that share a visitorId', MERGED, true);
const HARDWARE = ['memory upgrade', 'second graphics card and a monitor'];
check('MATCH_LINKED_ID: signed-in visitors keep their visitorId', { ...RETURNS, ...Object.fromEntries(Object.entries(SPLIT).filter(([name]) => !HARDWARE.includes(name))) }, true, 'account-1');
check('MATCH_LINKED_ID: other hardware of one account gets its own visitorId', Object.fromEntries(HARDWARE.map(name => [name, SPLIT[name]])), false, 'account-1');
