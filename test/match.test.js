import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { signalsFrom, similarity, bestMatch, gpuOf, MIN_OVERLAP, WIDE_GATES, THRESHOLD, RETURN_THRESHOLD, WIDE_THRESHOLD } from '../src/match.js';
const fixture = JSON.parse(fs.readFileSync(new URL('./fixtures/edge-identify-body.json', import.meta.url), 'utf8'));
const ja4 = 't13d1516h2_8daaf6152771_02713d6af862';
const userAgent = fixture.botd.userAgent.value;
const base = signalsFrom({ components: fixture.components, ja4, userAgent });
test('signalsFrom hashes components and ignores durations', () => {
  assert.deepEqual(Object.keys(signalsFrom({ components: { canvas: null, audio: 'str', webGlBasics: { value: null }, webGlExtensions: { error: 'e' }, fonts: { value: 0 } } })), ['webGlBasics', 'fonts']);
  assert.deepEqual(signalsFrom({ components: null, ja4: null, userAgent: '' }), {});
  const hashed = structuredClone(fixture.components);
  for (const name of ['canvas', 'webGlExtensions']) { hashed[name] = { hash: base[name] }; }
  assert.deepEqual(signalsFrom({ components: hashed, ja4, userAgent }), base);
  assert.equal('canvas' in signalsFrom({ components: { canvas: { hash: 'invalid' }, audio: { hash: base.canvas } } }), false);
  assert.equal(Object.keys(base).length, 42);
  assert.deepEqual(signalsFrom({ components: { ja4: { value: 1 }, constructor: { value: 1 } } }), {});
  assert.equal('phoneScreen' in signalsFrom({ components: { phoneScreen: { value: '402' } } }), true);
  assert.ok(Object.values(base).every(v => /^[0-9a-f]{12}$/.test(v)));
  const changed = structuredClone(fixture.components);
  for (const c of Object.values(changed)) if (c && typeof c === 'object') c.duration = 999;
  assert.deepEqual(signalsFrom({ components: changed, ja4, userAgent }), base);
});
test('similarity weighted formula and fixture mutations', () => {
  assert.equal(THRESHOLD, 0.8);
  assert.deepEqual(WIDE_GATES, ['timezone', 'languages', 'hardwareConcurrency', 'moreFonts']);
  for (const key of ['webGlBasics', 'deviceMemory', 'hardwareConcurrency']) {
    const changed = { ...base, [key]: 'changed', ...(key === 'webGlBasics' && { gpu: 'changed' }) };
    assert.equal(similarity(base, changed), 0, key);
  }
  const noMemory = { ...base };
  delete noMemory.deviceMemory;
  assert.ok(similarity(base, { ...noMemory, hardwareConcurrency: 'changed' }) > 0.95);
  const noCpu = { ...base };
  delete noCpu.hardwareConcurrency;
  delete noCpu.deviceMemory;
  assert.ok(similarity(noCpu, { ...base, hardwareConcurrency: 'changed' }) > 0.95);
  assert.ok(similarity({ ...base, hardwareConcurrency: 'changed' }, noCpu) > 0.95);
  const noWebGl = { ...base };
  delete noWebGl.webGlBasics;
  assert.equal(similarity(base, noWebGl), 1);
  assert.equal(similarity(base, { ...base, timezone: 'changed' }, WIDE_GATES), 0);
  assert.equal(similarity({canvas:'x',timezone:'y'}, {canvas:'x',timezone:'z'}), 10/14);
  assert.equal(similarity({foo:'1',canvas:'x'}, {foo:'2',canvas:'x'}), 10/11);
  assert.equal(similarity({canvas:'x',fonts:'f'}, {canvas:'x'}), 1);
  assert.equal(similarity({uaFamily:'a',canvas:'x'}, {uaFamily:'b',canvas:'x'}), 0);
  assert.equal(similarity({uaFamily:'a',canvas:'x'}, {canvas:'x'}), 1);
  assert.equal(similarity({phoneScreen:'402',canvas:'x'}, {phoneScreen:'390',canvas:'x'}), 0, 'another iPhone model');
  assert.equal(similarity({phoneScreen:'402',canvas:'x'}, {canvas:'x'}), 1, 'landscape visit sends no phoneScreen');
  const mutate = keys => { const c=structuredClone(fixture.components); for (const k of keys) c[k].value='changed'; return signalsFrom({components:c,ja4,userAgent}); };
  const mild=similarity(base,mutate(['timezone','languages','screenResolution','dateTimeLocale']));
  assert.ok(mild >= .85 && mild < 1);
  assert.ok(similarity(base,mutate(['canvas','webGlBasics','webGlExtensions','audio','fonts','fontPreferences'])) < .85);
  assert.ok(similarity(base,signalsFrom({components:fixture.components,ja4:ja4+'x',userAgent:userAgent.replace('159','160')})) >= .85);
});
test('bestMatch threshold, overlap and tie order', () => {
  assert.equal(MIN_OVERLAP, 0.7);
  const full = { canvas: 'c', webGlBasics: 'w', audio: 'a' };
  assert.deepEqual(bestMatch(full, [{ visitorId: 'enough', signals: { canvas: 'c', webGlBasics: 'w' } }]), { visitorId: 'enough', score: 1 });
  assert.deepEqual(bestMatch(full, [{ visitorId: 'too-sparse', signals: { canvas: 'c', audio: 'a' } }]), { visitorId: null, score: 0 });
  assert.deepEqual(bestMatch(full, [{ visitorId: 'sparse', signals: { canvas: 'c' } }, { visitorId: 'full', signals: full }]), { visitorId: 'full', score: 1 });
  const s={canvas:'x'};
  assert.deepEqual(bestMatch(s,[]),{visitorId:null,score:0});
  assert.deepEqual(bestMatch(s,[{visitorId:'a',signals:s},{visitorId:'b',signals:s}]),{visitorId:'a',score:1});
  assert.equal(bestMatch({canvas:'x',foo:'y',bar:'q'},[{visitorId:'e',signals:{canvas:'x',foo:'y',bar:'z'}}],11/12).visitorId,'e');
  assert.deepEqual(bestMatch(s,[{visitorId:'z',signals:{canvas:'no'}}]),{visitorId:null,score:0});
  const gatedWide = { canvas: 'c', timezone: 'UTC', languages: 'en' };
  assert.deepEqual(bestMatch(gatedWide, [{ visitorId: 'wide', signals: { ...gatedWide, timezone: 'Asia/Tokyo' } }], 0.8, WIDE_GATES), { visitorId: null, score: 0 });
});
test('GPU extraction and same-address hardware rules', () => {
  const renderers = [
    ['ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Ti SUPER (0x00002705) Direct3D11 vs_5_0 ps_5_0, D3D11)', { model: 'geforce rtx 4070 ti super 0x00002705', kind: 'discrete' }],
    ['ANGLE (Intel, Mesa Intel(R) UHD Graphics 620 (KBL GT2), OpenGL 4.6 (Core Profile) Mesa 23.1)', { model: 'uhd graphics 620 kbl gt2', kind: 'integrated' }],
    ['ANGLE (AMD, AMD Radeon Graphics (radeonsi, renoir, LLVM 15.0.7, DRM 3.49, 6.2), OpenGL 4.6)', { model: 'radeon graphics renoir', kind: 'integrated' }],
    ['ANGLE (Apple, ANGLE Metal Renderer: Apple M1 Pro, Unspecified Version)', { model: 'apple m1 pro', kind: null }],
    ['Adreno (TM) 740', { model: 'adreno 740', kind: null }],
    ['ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)', { model: null, kind: 'software' }],
  ];
  for (const [renderer, expected] of renderers) assert.deepEqual(gpuOf({ rendererUnmasked: renderer }), expected);
  for (const value of [undefined, null, 'x', [], { rendererUnmasked: 7 }]) assert.deepEqual(gpuOf(value), { model: null, kind: null });
  const old = { webGlBasics: 'card-a', gpu: 'id-a', gpuKind: 'integrated', deviceMemory: 'mem', hardwareConcurrency: 'cpu', canvas: 'c', fonts: 'f', screenResolution: 's', timezone: 'z', languages: 'l' };
  const newDriver = { ...old, webGlBasics: 'new-driver' };
  assert.equal(similarity(old, newDriver), 1);
  const secondCard = { ...old, webGlBasics: 'card-b', gpu: 'id-b', gpuKind: 'discrete' };
  assert.equal(similarity(old, secondCard, [], true), THRESHOLD);
  assert.equal(similarity(old, secondCard), 0);
  assert.equal(similarity(old, secondCard, [], false), 0);
  assert.equal(similarity({ ...old, fonts: 'x', screenResolution: 'x' }, old, [], false), 0);
  assert.ok(similarity({ ...old, fonts: 'x', screenResolution: 'x' }, old, [], true) > 0);
  assert.equal(similarity({ ...old, fonts: 'x', screenResolution: 'x' }, old, [], null) > 0, true);
  assert.equal(similarity({ ...old, osMajor: '000000000010' }, { ...old, osMajor: '000000000011' }), 0);
  assert.equal(similarity({ ...old, osMajor: '000000000011' }, { ...old, osMajor: '000000000010' }), 1);
  const noMemory = { ...old };
  delete noMemory.deviceMemory;
  assert.equal(similarity({ ...noMemory, hardwareConcurrency: 'different' }, noMemory, [], false), 0);
  assert.ok(similarity({ ...noMemory, hardwareConcurrency: 'different' }, noMemory, [], true) > 0);
  assert.ok(similarity({ ...noMemory, hardwareConcurrency: 'different' }, noMemory, [], null) > 0);
  assert.equal(similarity(old, { ...secondCard, fonts: 'changed' }, [], true), 0);
  const noMemoryOld = { ...old };
  delete noMemoryOld.deviceMemory;
  assert.equal(similarity(noMemoryOld, { ...secondCard, deviceMemory: undefined }, [], true), 0);
  assert.ok(similarity({ ...old, fonts: 'changed' }, old, [], false) > 0);
  const oldWithoutGpu = { ...old };
  delete oldWithoutGpu.gpu;
  assert.equal(similarity(oldWithoutGpu, { ...oldWithoutGpu, webGlBasics: 'changed' }), 0);
});

test('bestMatch enforces recency and prefers home address ties', () => {
  const s = { canvas: 'c' };
  const candidates = [{ visitorId: 'away', signals: s, ip: '203.0.113.8', ts: 30 }, { visitorId: 'home', signals: s, ip: '203.0.113.7', ts: 30 }];
  const isHome = c => c.ip === '203.0.113.7';
  assert.equal(bestMatch(s, candidates, 0.8, [], { sameAddress: isHome }).visitorId, 'home');
  assert.equal(bestMatch(s, [...candidates].reverse(), 0.8, [], { sameAddress: isHome }).visitorId, 'home');
  const a = { canvas: 'c', timezone: 'z', languages: 'l' };
  const b = { ...a, languages: 'x' };
  assert.ok(similarity(a, b) > THRESHOLD && similarity(a, b) < RETURN_THRESHOLD);
  assert.equal(bestMatch(a, [{ visitorId: 'recent', signals: b, ts: 30 }], 0.8, [], { recent: 20 }).visitorId, 'recent');
  assert.equal(bestMatch(a, [{ visitorId: 'old', signals: b, ts: 10 }], 0.8, [], { recent: 20 }).visitorId, null);
  assert.equal(bestMatch(a, [{ visitorId: 'home', signals: a, ts: 10 }], 0.8, [], { recent: 20, sameAddress: () => true }).visitorId, 'home');
  const highA = { canvas: 'c', webGlBasics: 'w', timezone: 'z', languages: 'l', fonts: 'f' };
  const highB = { ...highA, languages: 'x' };
  assert.ok(similarity(highA, highB) > RETURN_THRESHOLD && similarity(highA, highB) < WIDE_THRESHOLD);
  const oldHigh = [{ visitorId: 'old', signals: highB, ts: 10 }];
  assert.equal(bestMatch(highA, oldHigh, 0.8, [], { recent: 20, sameAddress: () => true }).visitorId, 'old');
  assert.equal(bestMatch(highA, oldHigh, 0.8, [], { recent: 20, sameAddress: () => false }).visitorId, null);
});

test('bestMatch reads perfect candidate signals once and skips later candidates', () => {
  let firstReads = 0, secondReads = 0;
  const candidates = [
    { visitorId: 'first', get signals() { firstReads++; return { canvas: 'x' }; } },
    { visitorId: 'second', get signals() { secondReads++; return { canvas: 'x' }; } },
  ];
  assert.deepEqual(bestMatch({ canvas: 'x' }, candidates), { visitorId: 'first', score: 1 });
  assert.deepEqual([firstReads, secondReads], [1, 0]);
});

test('an emulated phone sends no signals of the phone', () => {
  const ua = 'Mozilla/5.0 (Linux; Android 13; Pixel 7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Mobile Safari/537.36';
  const components = platform => ({ ...structuredClone(fixture.components), platform: { value: platform }, userAgentData: { value: { platform: 'Android', platformVersion: '13' } }, touchSupport: { value: { maxTouchPoints: 1 } }, phoneScreen: { value: [412, 2.625] }, moreFonts: { value: [] } });
  const windows = signalsFrom({ components: components('Win32'), userAgent: ua });
  for (const name of ['uaFamily', 'userAgentData', 'osMajor', 'screenResolution', 'screenFrame', 'touchSupport', 'phoneScreen', 'moreFonts']) assert.equal(name in windows, false, name);
  assert.ok(windows.canvas);
  for (const platform of ['Linux armv81', 'Linux x86_64']) { const signals = signalsFrom({ components: components(platform), userAgent: ua }); assert.ok(signals.uaFamily); assert.ok(signals.phoneScreen); }
  const mac = signalsFrom({ components: components('MacIntel'), userAgent: ua });
  assert.equal('uaFamily' in mac, false);
  const macWithoutHints = signalsFrom({ components: { ...components('MacIntel'), userAgentData: undefined }, userAgent: ua });
  assert.ok(macWithoutHints.uaFamily);
  assert.ok(macWithoutHints.phoneScreen);
  const iphoneUA = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1';
  const iphoneWindows = signalsFrom({ components: components('Win32'), userAgent: iphoneUA });
  assert.equal('uaFamily' in iphoneWindows, false);
  assert.equal('phoneScreen' in iphoneWindows, false);
  const iphoneNative = signalsFrom({ components: { ...components('iPhone'), userAgentData: undefined }, userAgent: iphoneUA });
  assert.ok(iphoneNative.uaFamily);
  assert.ok(iphoneNative.phoneScreen);
});

test('Brave: the signals it randomises per session are left out, and it is told apart from Chrome', () => {
  const brave = (seed, brands = ['Brave']) => {
    const c = structuredClone(fixture.components);
    c.userAgentData.value.brands = brands;
    // What Brave 1.101 changed between two profiles: canvas, audio, plugins, CPU count, memory.
    Object.assign(c, { canvas: { value: 'c' + seed }, audio: { value: seed }, plugins: { value: ['p' + seed] }, hardwareConcurrency: { value: 4 + seed }, deviceMemory: { value: seed } });
    return signalsFrom({ components: c, ja4, userAgent });
  };
  const [a, b] = [brave(1), brave(2)];
  for (const name of ['canvas', 'audio', 'plugins', 'hardwareConcurrency', 'deviceMemory']) assert.equal(name in a, false, name);
  assert.equal(similarity(a, b), 1);
  assert.equal(similarity(a, brave(1, ['Google Chrome'])), 0, 'Chrome with the same User-Agent is another browser');
  assert.ok(similarity(brave(1, ['Google Chrome']), brave(2, ['Google Chrome'])) < 0.85, 'other browsers keep every signal');
});
