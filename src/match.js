import { hash } from 'node:crypto';
import { ja4Stable } from './ja4.js';
import { sources } from '@fingerprintjs/fingerprintjs';

export const WEIGHTS = {
  canvas: 10, webGlBasics: 10, webGlExtensions: 6, audio: 8, fonts: 8,
  fontPreferences: 6, math: 4, plugins: 3, screenResolution: 3, screenFrame: 1,
  hardwareConcurrency: 3, deviceMemory: 2, timezone: 4, languages: 3,
  dateTimeLocale: 2, platform: 3, userAgentData: 3, touchSupport: 2,
  colorGamut: 2, ja4: 6, uaFamily: 4, http2: 3, headerOrder: 2, phoneScreen: 3,
};
// Hard gates: another browser family, a phone with another screen width, or other hardware is another device whatever else matches.
// CPU cores count only when both visits report memory: Safari and Firefox do not, and may clamp or fake the core count.
const GATES = ['uaFamily', 'phoneScreen', 'webGlBasics', 'deviceMemory'];
// On another network only near-identical visitors match, and one with another time zone or language is more likely a stranger with the same model.
export const WIDE_GATES = ['timezone', 'languages'];
export const THRESHOLD = 0.8;
// The share of the richer side's total weight that both sides must have, since similarity() compares only shared signals. A browser missing WebGL and audio still shares 0.79 of its signals.
export const MIN_OVERLAP = 0.7;
// For candidates from another network that share only the ASN or the JA4 with the visitor (thousands of browsers do).
export const WIDE_THRESHOLD = 0.95;
// Brave randomises these per site and session (measured on Brave 1.101: they change in every new profile and private window,
// leaving a similarity of 0.76), so they are left out for it. Its User-Agent is Chrome's; its client hints name it.
const BRAVE_RANDOMISED = new Set(['canvas', 'audio', 'plugins', 'hardwareConcurrency', 'deviceMemory']);
const COMPONENT_NAMES = new Set([...Object.keys(sources), 'phoneScreen']);
function h12(s) { return hash('sha256', s).slice(0, 12); }
export function signalsFrom({ components, ja4, userAgent, http2, headerOrder } = {}) {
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
  if (typeof ja4 === 'string' && ja4.length) signals.ja4 = h12(ja4Stable(ja4));
  // Brave sends Chrome's User-Agent; naming it keeps it apart from Chrome on the same machine with the signals it has left.
  if (typeof userAgent === 'string' && userAgent.length) signals.uaFamily = h12((brave ? 'Brave ' : '') + userAgent.replace(/\d+/g, '#'));
  // Akamai format SETTINGS|WINDOW_UPDATE|PRIORITY|PSEUDO_HEADERS; PRIORITY grows with every stream on a connection, so drop it.
  if (typeof http2 === 'string' && http2.length) signals.http2 = h12(http2.split('|').filter((_, i) => i !== 2).join('|'));
  if (typeof headerOrder === 'string' && headerOrder.length) signals.headerOrder = h12(headerOrder);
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
export function similarity(a, b, gates = []) {
  if ([...GATES, ...gates].some(key => a[key] !== undefined && b[key] !== undefined && a[key] !== b[key])) return 0;
  if (a.deviceMemory !== undefined && b.deviceMemory !== undefined && a.hardwareConcurrency !== undefined && b.hardwareConcurrency !== undefined && a.hardwareConcurrency !== b.hardwareConcurrency) return 0;
  let total = 0, equal = 0;
  for (const key of Object.keys(a)) if (Object.hasOwn(b, key)) {
    const weight = WEIGHTS[key] ?? 1;
    total += weight;
    if (a[key] === b[key]) equal += weight;
  }
  return total ? equal / total : 0;
}
export function bestMatch(signals, candidates, threshold = THRESHOLD, gates = []) {
  let visitorId = null, score = 0;
  for (const { visitorId: candidateId, signals: candidateSignals } of candidates) {
    let shared = 0, visitTotal = 0, candidateTotal = 0;
    for (const key of Object.keys(signals)) {
      const weight = WEIGHTS[key] ?? 1;
      visitTotal += weight;
      if (Object.hasOwn(candidateSignals, key)) shared += weight;
    }
    for (const key of Object.keys(candidateSignals)) candidateTotal += WEIGHTS[key] ?? 1;
    const overlap = Math.max(visitTotal, candidateTotal) ? shared / Math.max(visitTotal, candidateTotal) : 0;
    if (overlap < MIN_OVERLAP) continue;
    const candidateScore = similarity(signals, candidateSignals, gates);
    if (visitorId === null || candidateScore > score) { score = candidateScore; visitorId = candidateId; }
    if (score === 1) break;
  }
  return score >= threshold ? { visitorId, score } : { visitorId: null, score };
}
