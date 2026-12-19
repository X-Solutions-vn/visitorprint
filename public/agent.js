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
function settle(promise) {
  return Promise.race([promise, new Promise(resolve => setTimeout(resolve, 1000, null))]);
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

function lsGet() { try { return localStorage.getItem(KEY); } catch { return null; } }
function lsSet(value) { try { localStorage.setItem(KEY, value); } catch {} }

// frame: URL of public/frame.html on another site (another registrable domain, HTTPS) to detect Chromium incognito.
export async function load({ endpoint = '', frame = null } = {}) {
  const privacy = incognito(frame).catch(() => null); // started first: the frame needs a round trip to the other site
  const [FP, BotD] = await Promise.all([import(endpoint + '/fp.esm.js'), import(endpoint + '/botd.esm.js')]);
  const [fp, botd] = await Promise.all([FP.load({ monitoring: false }), BotD.load({ monitoring: false })]);
  return {
    async get({ linkedId, tag } = {}) {
      const [{ components }, idbToken, isIncognito] = await Promise.all([fp.get(), idb('readonly', s => s.get(KEY)), settle(privacy)]);
      const phone = phoneScreen();
      if (phone) components.phoneScreen = { value: phone };
      const stored = [lsGet(), idbToken].filter(t => typeof t === 'string');
      const res = await fetch(endpoint + '/identify', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ components, botd: botd.getComponents() ?? null, stored, incognito: isIncognito, url: location.href, linkedId, tag }),
      });
      if (!res.ok) throw new Error('identify failed: HTTP ' + res.status);
      const { token, ...result } = await res.json();
      lsSet(token);
      await idb('readwrite', s => s.put(token, KEY));
      return result; // { requestId, visitorId, visitorFound, confidence, sealedResult? }
    },
  };
}
