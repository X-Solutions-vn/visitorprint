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
// incognito too, so there it says nothing. null = cannot tell.
async function incognito() {
  try {
    await navigator.storage.getDirectory();
    return navigator.userAgentData ? null : false;
  } catch (error) {
    return error?.name === 'SecurityError' || (error?.name === 'UnknownError' && /transient/i.test(error.message)) ? true : null;
  }
}

function lsGet() { try { return localStorage.getItem(KEY); } catch { return null; } }
function lsSet(value) { try { localStorage.setItem(KEY, value); } catch {} }

export async function load({ endpoint = '' } = {}) {
  const [FP, BotD] = await Promise.all([import(endpoint + '/fp.esm.js'), import(endpoint + '/botd.esm.js')]);
  const [fp, botd] = await Promise.all([FP.load({ monitoring: false }), BotD.load({ monitoring: false })]);
  return {
    async get({ linkedId, tag } = {}) {
      const [{ components }, idbToken, isIncognito] = await Promise.all([fp.get(), idb('readonly', s => s.get(KEY)), settle(incognito())]);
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
