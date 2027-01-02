// Browser agent: collects FingerprintJS + BotD signals, posts them to /identify and keeps the signed visitor token
// in localStorage and IndexedDB (the server adds an httpOnly cookie), so clearing one store does not lose the visitor.
const KEY = '_fpv';

function idb(mode, op) {
  const work = new Promise(resolve => {
    try {
      const open = indexedDB.open('visitorprint', 1);
      open.onupgradeneeded = () => open.result.createObjectStore('kv');
      open.onerror = () => resolve(null);
      open.onsuccess = () => {
        const db = open.result;
        try {
          const tx = db.transaction('kv', mode);
          const req = op(tx.objectStore('kv'));
          tx.oncomplete = () => { db.close(); resolve(req.result ?? null); }; // a write counts only once committed
          tx.onerror = tx.onabort = () => { db.close(); resolve(null); };
        } catch { db.close(); resolve(null); }
      };
    } catch { resolve(null); }
  });
  return settle(work);
}

// Some WebKit builds never settle indexedDB.open; do not let a storage call hang identification.
function settle(promise, ms = 1000) {
  return Promise.race([promise, new Promise(resolve => setTimeout(resolve, ms, null))]);
}

// Private windows refuse the origin-private file system: Firefox with SecurityError, Safari/WebKit with an "unknown transient"
// UnknownError (measured on Firefox 159 and Playwright WebKit). Chromium (the only engine with userAgentData) allows it in
// incognito too. There a frame from another site (`frame`) gets no storage access, because incognito blocks third-party
// cookies (measured on Edge 159 InPrivate and Chromium 147 incognito); a user who blocks them everywhere looks the same.
// Brave blocks them by default, so it is not asked. null = cannot tell.
async function incognito(frame) {
  try {
    await navigator.storage.getDirectory();
  } catch (error) {
    return error?.name === 'SecurityError' || (error?.name === 'UnknownError' && /transient/i.test(error.message)) ? true : null;
  }
  if (!navigator.userAgentData) return false;
  // https only: a javascript: URL would run in this page's origin (the frame is allow-same-origin).
  if (!/^https:\/\//i.test(frame) || 'brave' in navigator) return null;
  const access = await new Promise(resolve => {
    const iframe = document.createElement('iframe');
    const done = value => { removeEventListener('message', onMessage); iframe.remove(); resolve(value); };
    const onMessage = event => { if (event.source === iframe.contentWindow) done(event.data?.visitorprintStorageAccess); };
    addEventListener('message', onMessage);
    setTimeout(done, 5000, null);
    iframe.hidden = true;
    iframe.sandbox = 'allow-scripts allow-same-origin'; // no navigation or popups; the answer is the same (measured)
    iframe.src = frame;
    document.documentElement.append(iframe);
  });
  return typeof access === 'boolean' ? !access : null;
}

// Phones in portrait: screen width in CSS px and pixel ratio tell iPhone models apart (FingerprintJS skips the screen on
// Safari 17+). iOS Private tabs fake the screen size (an iPhone 17 Pro reports 414×896, measured in the iOS 26.5 Simulator)
// but not the viewport; width × zoom is the same with or without a viewport meta tag and at any pinch zoom.
// ponytail: landscape and tablets (Split View resizes the window) send nothing, so they cannot separate models.
function phoneScreen() {
  const vv = globalThis.visualViewport;
  if (!vv || !matchMedia('(pointer: coarse) and (orientation: portrait)').matches || Math.min(screen.width, screen.height) >= 600) return undefined;
  return [Math.round(vv.width * vv.scale), devicePixelRatio];
}

// Fonts FingerprintJS does not check (its own list has 50): they come with Office, Adobe, Windows versions, developer tools,
// Vietnamese software and Linux, so two PCs of one model with other software differ. Measured in an empty frame, because in
// the page itself a web font the site loaded counted as installed. The frame is rendered, not hidden: in a hidden one Firefox
// with fingerprinting protection gives another list. About 50 ms in Chromium, 18 ms in Firefox and WebKit, so load() keeps
// the list. Phones and tablets are skipped: their fonts come with the OS.
const MORE_FONTS = (
  'Aharoni|Aldhabi|Aptos|Aptos Display|Avenir Next|Bahnschrift|Baskerville Old Face|Bell MT|Berlin Sans FB|' +
  'Bernard MT Condensed|Bodoni MT|Book Antiqua|Bookman Old Style|Bradley Hand ITC|Britannic Bold|Brush Script MT|' +
  'Calisto MT|Cascadia Code|Cascadia Mono|Castellar|Centaur|Chiller|Colonna MT|Cooper Black|Copperplate Gothic Bold|' +
  'Consolas|Curlz MT|DejaVu Sans|DengXian|Dubai|Ebrima|Edwardian Script ITC|Elephant|Engravers MT|Eras Bold ITC|FangSong|' +
  'Felix Titling|Fira Code|Fira Sans|Footlight MT Light|Forte|Freestyle Script|French Script MT|Gabriola|Gadugi|Garamond|' +
  'Gigi|Gill Sans MT|Gloucester MT Extra Condensed|Goudy Old Style|Harlow Solid Italic|Harrington|High Tower Text|' +
  'HoloLens MDL2 Assets|Imprint MT Shadow|Informal Roman|Inter|JetBrains Mono|Jokerman|Juice ITC|KaiTi|Kristen ITC|' +
  'Kunstler Script|Lato|Leelawadee UI|Liberation Sans|Lucida Fax|Lucida Handwriting|Magneto|Maiandra GD|Malgun Gothic|' +
  'Matura MT Script Capitals|Meiryo|Microsoft JhengHei|Microsoft YaHei|Mistral|Modern No. 20|Mongolian Baiti|Montserrat|' +
  'MS Reference Sans Serif|Myriad Pro|Niagara Solid|Nirmala UI|Noto Sans|Old English Text MT|Onyx|Open Sans|OpenSymbol|' +
  'Papyrus|Parchment|Perpetua|Playbill|Poor Richard|Poppins|Rage Italic|Ravie|Roboto|Rockwell|Sans Serif Collection|' +
  'Script MT Bold|Segoe Fluent Icons|Segoe UI Variable|Showcard Gothic|Sitka Text|Snap ITC|Source Code Pro|Stencil|SWGDT|' +
  'Tahoma|Tempus Sans ITC|Tw Cen MT|Ubuntu|Urdu Typesetting|UTM Avo|Viner Hand ITC|Vivaldi|Vladimir Script|VNI-Times|' +
  '.VnTime|Wide Latin|Yu Gothic|Yu Mincho'
).split('|');


function moreFonts() {
  if (matchMedia('(pointer: coarse)').matches) return undefined;
  const frame = document.createElement('iframe');
  try {
    frame.style.cssText = 'position:absolute;width:0;height:0;border:0;visibility:hidden';
    frame.tabIndex = -1; frame.setAttribute('aria-hidden', 'true');
    document.documentElement.append(frame);
    const context = frame.contentDocument.createElement('canvas').getContext('2d');
    const width = font => { context.font = '72px ' + font; return context.measureText('mmMwWLliI0O&1').width; };
    const missing = width('serif');
    return MORE_FONTS.filter(font => width('"' + font + '",serif') !== missing);
  } catch { return undefined; } finally { frame.remove(); }
}






// Checks for the server's smart signals, sent apart from the components (they would change the visitor's signals).
// devtoolsMs: a console.table nobody renders takes 0 ms (measured on Edge 159, Firefox 159); open DevTools, or an automation
// client listening to the console (Playwright on Edge and WebKit), take 2-5 ms. The fastest of five, so a busy moment does not
// count. canvasNoise: pixels of a two-colour canvas read back changed (Brave 165 of 256, Firefox resistFingerprinting all of
// them; 0 in Edge, Firefox and WebKit, private windows included).
function devtoolsMs() {
  const rows = Array.from({ length: 200 }, (_, i) => ({ a: i, b: i, c: i, d: i, e: i, f: i, g: i, h: i, i, j: i }));
  let best = Infinity;
  console.groupCollapsed('visitorprint');
  for (let i = 0; i < 5; i++) {
    const start = performance.now();
    console.table(rows);
    best = Math.min(best, performance.now() - start);
  }
  console.groupEnd();
  return Math.round(best * 100) / 100;
}

function canvasNoise() {
  try {
    const canvas = document.createElement('canvas');
    canvas.width = canvas.height = 16;
    const context = canvas.getContext('2d', { willReadFrequently: true });
    context.fillStyle = '#ff0000';
    context.fillRect(0, 0, 16, 8);
    context.fillStyle = '#0000ff';
    context.fillRect(0, 8, 16, 8);
    const data = context.getImageData(0, 0, 16, 16).data;
    let changed = 0;
    for (let i = 0; i < data.length; i += 4) {
      const red = i < 512;
      if (data[i] !== (red ? 255 : 0) || data[i + 1] !== 0 || data[i + 2] !== (red ? 0 : 255) || data[i + 3] !== 255) changed++;
    }
    return changed;
  } catch {
    return 256; // no canvas
  }
}

// Browser APIs a page script replaced. A native method or getter prints `function [get ]name() { [native code] }`, has no
// prototype of its own, sits on the prototype (not the instance), and a getter refuses an object that is not a real instance:
// all of them in Edge 159, Brave 1.101, Firefox 159 and WebKit (measured). A JS override breaks one of these; one wrapped in a
// Proxy prints no name. Unless it also patches Function.prototype.toString, which is then checked itself.
const NATIVE = [['HTMLCanvasElement', 'toDataURL'], ['CanvasRenderingContext2D', 'getImageData'], ['WebGLRenderingContext', 'getParameter'],
  ['WebGL2RenderingContext', 'getParameter'], ['AudioBuffer', 'getChannelData'], ['Navigator', 'hardwareConcurrency'], ['Navigator', 'userAgent'],
  ['Navigator', 'platform'], ['Navigator', 'languages'], ['Navigator', 'webdriver'], ['Screen', 'width'], ['Screen', 'height'],
  ['Date', 'getTimezoneOffset'], ['Intl.DateTimeFormat', 'resolvedOptions'], ['Function', 'toString']];
function overridden() {
  const toString = Function.prototype.toString;
  const names = [];
  for (const [typeName, name] of NATIVE) {
    try {
      const type = typeName.split('.').reduce((object, key) => object?.[key], globalThis);
      if (!type) continue; // not in this browser (Playwright's WebKit on Windows has no AudioBuffer)
      const descriptor = Object.getOwnPropertyDescriptor(type.prototype, name);
      const fn = descriptor?.get ?? descriptor?.value;
      let fake = typeof fn !== 'function' || !new RegExp('^function (get )?' + name + '\\(\\) \\{\\s*\\[native code\\]\\s*\\}$').test(toString.call(fn)) || Object.hasOwn(fn, 'prototype');
      if (!fake && descriptor.get) {
        try { descriptor.get.call(Object.create(type.prototype)); fake = true; } catch {}
      }
      const own = { Navigator: navigator, Screen: screen }[typeName];
      if (fake || (own && Object.hasOwn(own, name))) names.push(typeName + '.' + name);
    } catch {
      names.push(typeName + '.' + name);
    }
  }
  return names;
}

// Mouse, touch and keyboard input since load(): counts only, never which key or where. synthetic: input events a page script
// dispatched itself (isTrusted false), as scripts that fill and click a page do. Automation through the browser (Playwright,
// Selenium) sends trusted input and is not counted there.
function watchInput() {
  const input = { moves: 0, clicks: 0, keys: 0, touches: 0, synthetic: 0 };
  const count = event => {
    if (!event.isTrusted) input.synthetic++;
    else if (event.type === 'pointermove') input.moves++;
    else if (event.type === 'pointerdown') input[event.pointerType === 'touch' ? 'touches' : 'clicks']++;
    else if (event.type === 'keydown') input.keys++;
  };
  for (const type of ['pointermove', 'pointerdown', 'mousemove', 'mousedown', 'keydown']) addEventListener(type, count, { capture: true, passive: true });
  return input;
}

// Runs fn while no other tab does. Two tabs opened together at a first visit would both ask without a token, and the second would be known by
// similarity only (verified: false), then and later. Waits 3 s at most; without Web Locks (plain HTTP, storage blocked) not at all.
async function alone(fn) {
  let release;
  const done = new Promise(resolve => { release = resolve; });
  await settle(new Promise(start => {
    if (navigator.locks) navigator.locks.request('visitorprint', () => { start(); return done; }).catch(start);
    else start();
  }), 3000);
  try { return await fn(); } finally { release(); }
}

function lsGet() { try { return localStorage.getItem(KEY); } catch { return null; } }
function lsSet(value) { try { localStorage.setItem(KEY, value); } catch {} }
async function tokens() { return [lsGet(), await idb('readonly', s => s.get(KEY))].filter(t => typeof t === 'string'); }

// endpoint: where the server is mounted ('' = this origin, '/fp' behind a proxy path); Fingerprint's other options (apiKey,
// region, ...) are ignored. frame: URL of public/frame.html on another site (another registrable domain, HTTPS) to detect
// Chromium incognito.
export async function load({ endpoint = '', frame = null } = {}) {
  endpoint = endpoint.replace(/\/+$/, ''); // '/' + '/identify' would name another host
  // Started first and given 3 s from here: a frame from another site needs a new renderer process, which took up to 2 s on a
  // busy desktop (measured). get() right after load() waits for the rest of those 3 s at most, a later get() not at all.
  // An answer that comes after those 3 s is kept: every request built from then on sends it.
  let isIncognito = null;
  const privacy = settle(incognito(frame).catch(() => null).then(answer => { isIncognito = answer; }), 3000);
  const input = watchInput();
  let fonts;
  // From the server, as Fingerprint's npm agent downloads its code: bundlers leave these imports alone.
  const [FP, BotD] = await Promise.all([import(/* @vite-ignore */ /* webpackIgnore: true */ endpoint + '/fp.esm.js'), import(/* @vite-ignore */ /* webpackIgnore: true */ endpoint + '/botd.esm.js')]);
  const [fp, botd] = await Promise.all([FP.load({ monitoring: false }), BotD.load({ monitoring: false })]);
  return {
    async get({ linkedId, tag } = {}) {
      const [{ components }, stored] = await Promise.all([fp.get(), tokens(), privacy]);
      const phone = phoneScreen();
      if (phone) components.phoneScreen = { value: phone };
      fonts ??= moreFonts() ?? null;
      if (fonts) components.moreFonts = { value: fonts };
      const checks = { devtoolsMs: devtoolsMs(), canvasNoise: canvasNoise(), overridden: overridden(), input };
      // Send only hashes for large values the server never reads; keep FingerprintJS's reused components untouched.
      let requestComponents = components;
      if (globalThis.crypto?.subtle) {
        try {
          requestComponents = { ...components };
          for (const name of ['canvas', 'webGlExtensions']) {
            const value = components[name]?.value;
            if (value === undefined) continue;
            const bytes = new TextEncoder().encode(JSON.stringify(value));
            const digest = await globalThis.crypto.subtle.digest('SHA-256', bytes);
            const hash = Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, '0')).join('').slice(0, 12);
            requestComponents[name] = { hash };
          }
        } catch { requestComponents = components; }
      }
      const identify = async stored => {
        const res = await fetch(endpoint + '/identify', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          signal: AbortSignal.timeout?.(10000), // older browsers have no timeout() and wait
          body: JSON.stringify({ components: requestComponents, botd: botd.getComponents() ?? null, stored, incognito: isIncognito, url: location.href, linkedId, tag, checks }),
        });
        if (!res.ok) throw new Error('identify failed: HTTP ' + res.status);
        const { token, ...result } = await res.json();
        lsSet(token);
        await idb('readwrite', s => s.put(token, KEY));
        return result; // { requestId, visitorId, visitorFound, confidence, sealedResult? }
      };
      return stored.length ? identify(stored) : alone(async () => identify(await tokens()));
    },
  };
}

// import FingerprintJS from 'visitorprint/agent', as from '@fingerprintjs/fingerprintjs-pro'.
export default { load };
