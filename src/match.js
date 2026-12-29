import { hash } from 'node:crypto';
import { ja4Stable } from './ja4.js';
import { sources } from '@fingerprintjs/fingerprintjs';

export const WEIGHTS = {
  canvas: 10, webGlBasics: 10, webGlExtensions: 6, audio: 8, fonts: 8,
  fontPreferences: 6, math: 4, plugins: 3, screenResolution: 3, screenFrame: 1,
  hardwareConcurrency: 3, deviceMemory: 2, timezone: 4, languages: 3,
  dateTimeLocale: 2, platform: 3, userAgentData: 3, touchSupport: 2,
  colorGamut: 2, ja4: 6, uaFamily: 4, http2: 3, headerOrder: 2, phoneScreen: 3, moreFonts: 5,
  gpu: 0, gpuKind: 0, osMajor: 0, // only for the rules below
};
// Hard gates: another browser family, a phone with another screen width, or other hardware is another device whatever else matches.
// CPU cores count only when both visits report memory: Safari and Firefox do not, and may clamp or fake the core count. On another address of the network they always count.
const GATES = ['uaFamily', 'phoneScreen', 'deviceMemory'];
// On another network only near-identical visitors match, and one with another time zone or language is more likely a stranger with the same model.
export const WIDE_GATES = ['timezone', 'languages', 'hardwareConcurrency', 'moreFonts'];
export const THRESHOLD = 0.8;
// The share of the richer side's total weight that both sides must have, since similarity() compares only shared signals. A browser missing WebGL and audio still shares 0.79 of its signals.
export const MIN_OVERLAP = 0.7;
// For candidates from another network that share only the ASN or the JA4 with the visitor (thousands of browsers do).
export const WIDE_THRESHOLD = 0.95;
// Below WIDE_THRESHOLD a candidate still matches when one of these is all that changed and every other visitor looked up scores at least LONE_MARGIN less.
// Chosen on bench/fpstalker.mjs: fonts and screen found 196 more returning visits and lost 7; plugins alone found 139 and lost 90.
const LONE_CHANGES = ['fonts', 'screenResolution'];
const LONE_MARGIN = 0.1;
// For candidates last seen more than 30 days ago: a machine gone that long has usually changed, so a similar one is more likely a stranger.
export const RETURN_THRESHOLD = 0.9;
// Brave randomises these per site and session (measured on Brave 1.101: they change in every new profile and private window,
// leaving a similarity of 0.76), so they are left out for it. Its User-Agent is Chrome's; its client hints name it.
const BRAVE_RANDOMISED = new Set(['canvas', 'audio', 'plugins', 'hardwareConcurrency', 'deviceMemory']);
const COMPONENT_NAMES = new Set([...Object.keys(sources), 'phoneScreen', 'moreFonts']);
// Phone emulation in the developer tools (measured on Edge 159) changes the User-Agent, client hints, screen and touch and hides moreFonts, but navigator.platform stays the PC's, which no phone sends. These signals describe the emulated phone, so they are left out.
// Without client hints only Windows counts: Safari on a Mac is not measured.
const EMULATED_UA = /Mobi|Android/;
const EMULATED = ['uaFamily', 'userAgentData', 'osMajor', 'screenResolution', 'screenFrame', 'touchSupport', 'phoneScreen', 'moreFonts'];
function h12(s) { return hash('sha256', s).slice(0, 12); }
// The graphics card without its driver: a driver update changes the renderer text ("D3D11-31.0.15.1" to "D3D11-32.0.15.2", the Mesa and NVIDIA versions on Linux), the model and chip ID stay. kind is null when the name does not tell (Apple, phones). At most 512 characters are read, because the client chooses the text.
export function gpuOf(basics) {
  const text = [basics?.rendererUnmasked, basics?.renderer].find(t => typeof t === 'string' && t && t !== 'WebKit WebGL')?.slice(0, 512) ?? '';
  if (/swiftshader|llvmpipe|softpipe|basic render|software/i.test(text)) return { model: null, kind: 'software' };
  const names = text.replace(/\((?:r|tm)\)/gi, '').match(/\b(?:geforce|quadro|nvidia|radeon|firepro|u?hd graphics|iris|arc|intel|adreno|mali|powervr|apple)\b[^(),/]*/gi) ?? [];
  const model = names.map(name => name.replace(/\s*\b(?:direct3d|d3d|opengl|vulkan|metal|series).*$/i, '').replace(/^(?:(?:nvidia|intel|ati|amd)\s+)+/i, '').replace(/\s+/g, ' ').trim().toLowerCase())
    .filter(name => name && !['nvidia', 'intel', 'apple'].includes(name)).sort((a, b) => b.length - a.length)[0];
  if (!model) return { model: null, kind: null };
  const chip = (/\((0x[0-9a-f]{8})\)/i.exec(text) ?? /\(radeonsi, (\w+)/i.exec(text) ?? /\((\w+ GT\w+)\)/i.exec(text))?.[1].toLowerCase();
  const kind = /geforce|quadro|\b[rg]tx\b|radeon (?:rx|pro|hd)|firepro|\barc [ab]\d/.test(model) ? 'discrete'
    : /hd graphics|iris|^radeon(?: vega \d+)?(?: \d{3}m)?(?: graphics)?$|^arc(?: graphics)?$/.test(model) ? 'integrated' : null;
  return { model: chip ? model + ' ' + chip : model, kind };
}
export function signalsFrom({ components, ja4, userAgent, http2, headerOrder, canvasNoise } = {}) {
  const signals = {};
  const brave = Array.isArray(components?.userAgentData?.value?.brands) && components.userAgentData.value.brands.includes('Brave');
  if (components && typeof components === 'object') {
    for (const [name, component] of Object.entries(components)) {
      // Client-chosen names would be stored without limit and could stand for server signals such as ja4.
      if (!COMPONENT_NAMES.has(name)) continue;
      if (brave && BRAVE_RANDOMISED.has(name)) continue;
      if (component !== null && typeof component === 'object' && Object.hasOwn(component, 'value') && component.value !== undefined) signals[name] = h12(JSON.stringify(component.value));
      else if (['canvas', 'webGlExtensions'].includes(name) && typeof component?.hash === 'string' && /^[0-9a-f]{12}$/.test(component.hash)) signals[name] = component.hash;
    }
  }
  // Noise added to what a canvas reads back changes from visit to visit: that there is noise stays, the picture does not.
  if (Number.isInteger(canvasNoise) && canvasNoise > 0 && signals.canvas) signals.canvas = h12('noise');
  const emulated = EMULATED_UA.test(userAgent) && typeof components?.platform?.value === 'string' && (components.userAgentData?.value ? /^(?:Win|Mac)/ : /^Win/).test(components.platform.value);
  const { model, kind } = gpuOf(components?.webGlBasics?.value);
  if (model) signals.gpu = h12(model);
  if (kind) signals.gpuKind = h12(kind);
  // Zero-padded, so that versions compare as text.
  const version = components?.userAgentData?.value?.platformVersion;
  const osMajor = typeof version === 'string' ? parseInt(version, 10) : NaN;
  if (osMajor >= 0 && osMajor < 1e6) signals.osMajor = String(osMajor).padStart(12, '0');
  if (typeof ja4 === 'string' && ja4.length) signals.ja4 = h12(ja4Stable(ja4));
  // Brave sends Chrome's User-Agent; naming it keeps it apart from Chrome on the same machine with the signals it has left.
  if (typeof userAgent === 'string' && userAgent.length) signals.uaFamily = h12((brave ? 'Brave ' : '') + userAgent.replace(/\d+/g, '#'));
  // Akamai format SETTINGS|WINDOW_UPDATE|PRIORITY|PSEUDO_HEADERS; PRIORITY grows with every stream on a connection, so drop it.
  if (typeof http2 === 'string' && http2.length) signals.http2 = h12(http2.split('|').filter((_, i) => i !== 2).join('|'));
  if (typeof headerOrder === 'string' && headerOrder.length) signals.headerOrder = h12(headerOrder);
  if (emulated) for (const name of EMULATED) delete signals[name];
  return signals;
}
// A candidate from another network reaches WIDE_THRESHOLD only with the visit's browser (a gate) and canvas (weight 10: over
// 5% of any visit's total, 116 on Edge 159). The store looks those up by these two (wideKey, indexed), and on any network
// ranks first the visitors that also share every signal of weight 6 or more (heavyKey), so a busy carrier's or /24's other
// visitors cannot crowd a returning one out of the candidate limit.
const HEAVY = ['uaFamily', ...Object.keys(WEIGHTS).filter(key => WEIGHTS[key] >= 6)];
export function matchKeys(signals) {
  const key = names => h12(JSON.stringify(names.map(name => signals?.[name] ?? null)));
  return { wideKey: key(['uaFamily', 'canvas']), heavyKey: key(HEAVY) };
}
const differs = (a, b, key) => a[key] !== undefined && b[key] !== undefined && a[key] !== b[key];
// The parts of a machine that a browser update, a trip or a new monitor leaves alone. The store keeps the visitor's last ones, so that a
// stored ID arriving from another machine shows (event.hardwareChangedAt).
export function hardwareOf(signals) {
  const parts = Object.fromEntries(['platform', 'deviceMemory', 'hardwareConcurrency', 'gpu', 'gpuKind'].filter(key => signals?.[key] !== undefined).map(key => [key, signals[key]]));
  return Object.keys(parts).length ? parts : null;
}
// As in similarity(): cores count only next to memory, and a PC may switch between a card and its processor's graphics.
export const otherHardware = (a, b) => ['platform', 'deviceMemory'].some(key => differs(a, b, key)) ||
  (a.deviceMemory !== undefined && b.deviceMemory !== undefined && differs(a, b, 'hardwareConcurrency')) ||
  (differs(a, b, 'gpu') && !differs(a, b, 'gpuKind'));
const GPU_SIGNALS = ['webGlBasics', 'webGlExtensions', 'canvas'];
// One such change is a returning machine (a monitor, a trip, new fonts); several at once from another address, or all three on the same one, are another machine of the model.
// fontPreferences (text widths) only lowers the score: browser zoom changes it together with the screen resolution, and counted as fonts that made two changes.
const CHANGES = [['fonts', 'moreFonts'], ['screenResolution'], ['timezone', 'languages']];
export function similarity(a, b, gates = [], sameAddress = null) {
  if ([...GATES, ...gates].some(key => differs(a, b, key))) return 0;
  const memory = a.deviceMemory !== undefined && b.deviceMemory !== undefined;
  // Firefox and Safari report no memory and may clamp or fake the core count, so a change there is forgiven on the same address only.
  if ((memory || sameAddress === false) && differs(a, b, 'hardwareConcurrency')) return 0;
  // An operating system is upgraded, not downgraded: a visit with a lower version than the stored one is another machine.
  if (a.osMajor < b.osMajor) return 0;
  if (CHANGES.filter(keys => keys.some(key => differs(a, b, key))).length > (sameAddress === false ? 1 : 2)) return 0;
  // A driver update changes the renderer text, not the card.
  const sameGpu = a.gpu !== undefined && a.gpu === b.gpu;
  const otherCard = differs(a, b, 'webGlBasics') && !sameGpu;
  // A PC with two graphics cards uses either, and a crashed driver leaves software rendering. Accepted only from the same address with everything else equal, at the lowest score: the PC next to it may differ in nothing but the card.
  if (otherCard && !(sameAddress && memory && differs(a, b, 'gpuKind'))) return 0;
  let total = 0, equal = 0;
  for (const key of Object.keys(a)) if (Object.hasOwn(b, key)) {
    if (otherCard && GPU_SIGNALS.includes(key)) continue;
    const weight = WEIGHTS[key] ?? 1;
    total += weight;
    if (a[key] === b[key] || (key === 'webGlBasics' && sameGpu)) equal += weight;
  }
  const score = total ? equal / total : 0;
  return otherCard ? (score === 1 ? THRESHOLD : 0) : score;
}
export function bestMatch(signals, candidates, threshold = THRESHOLD, gates = [], { sameAddress = () => null, recent = -Infinity, lone = false } = {}) {
  let visitorId = null, score = 0, home = false, found = null, second = 0;
  for (const candidate of candidates) {
    const { visitorId: candidateId, signals: candidateSignals } = candidate;
    let shared = 0, visitTotal = 0, candidateTotal = 0;
    for (const key of Object.keys(signals)) {
      const weight = WEIGHTS[key] ?? 1;
      visitTotal += weight;
      if (Object.hasOwn(candidateSignals, key)) shared += weight;
    }
    for (const key of Object.keys(candidateSignals)) candidateTotal += WEIGHTS[key] ?? 1;
    const overlap = Math.max(visitTotal, candidateTotal) ? shared / Math.max(visitTotal, candidateTotal) : 0;
    if (overlap < MIN_OVERLAP) continue;
    const here = sameAddress(candidate);
    const candidateScore = similarity(signals, candidateSignals, gates, here);
    if (candidate.ts < recent && candidateScore < (here === false ? WIDE_THRESHOLD : RETURN_THRESHOLD)) continue;
    if (visitorId === null || candidateScore > score || (candidateScore === score && here && !home)) {
      if (candidateId !== visitorId) second = score;
      score = candidateScore; visitorId = candidateId; home = here !== false; found = candidateSignals;
    } else if (candidateId !== visitorId && candidateScore > second) second = candidateScore;
    if (score === 1 && home) break;
  }
  if (lone && score > 0 && score < threshold && score - second >= LONE_MARGIN) {
    const changed = Object.keys({ ...signals, ...found }).filter(key => WEIGHTS[key] !== 0 && signals[key] !== found[key]);
    if (changed.length === 1 && LONE_CHANGES.includes(changed[0])) return { visitorId, score };
  }
  return score >= threshold ? { visitorId, score } : { visitorId: null, score };
}
