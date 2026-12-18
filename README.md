# visitorprint

Self-hosted visitor identification in the style of Fingerprint Pro, built from open-source parts:
FingerprintJS v5 and BotD (both MIT) in the browser, a JA4 TLS fingerprint taken from the raw ClientHello on the server,
a persistent signed visitor ID, and fuzzy matching on the backend. Node 26 standard library only (`node:sqlite`, `node:tls`);
the two FingerprintJS packages are the only runtime dependencies. Tested on Node 26 and Microsoft Edge 159.

## Run

```sh
npm install
TOKEN_SECRET=change-me API_KEY=change-me \
TLS_KEY=key.pem TLS_CERT=cert.pem \
node src/server.js            # https://0.0.0.0:8443, demo page at /
```

| Variable | Meaning |
| --- | --- |
| `TOKEN_SECRET` (required) | HMAC key for the visitor token stored in the browser |
| `API_KEY` (required) | value of the `Auth-API-Key` header for the Server API |
| `TLS_KEY`, `TLS_CERT` | PEM files. With TLS the server reads the ClientHello itself and records JA4; without it, plain HTTP on 8080 |
| `SEAL_KEY` | base64 32-byte AES key: the browser gets an encrypted `sealedResult` (Fingerprint Pro format) |
| `WEBHOOK_URL`, `WEBHOOK_SECRET` | POST every event, signed `fpjs-event-signature: v1=<hmac-sha256>` |
| `TRUST_PROXY=1` | take the client IP from `X-Forwarded-For` and JA4 from `x-ja4` (set by your edge, e.g. a JA4-capable proxy) |
| `DB_FILE`, `PORT`, `HOST` | defaults `visitorprint.db`, 8443/8080, `0.0.0.0` |

## Use

In the page, served from the same origin as the server (directly, or through a reverse-proxy path such as `/fp`; there is no CORS,
and a first-party origin keeps the cookie from being blocked as third-party):

```js
import { load } from '/agent.js';                 // behind a proxy: import from '/fp/agent.js'
const agent = await load();                       // behind a proxy: load({ endpoint: '/fp' })
const { requestId, visitorId, visitorFound, confidence, sealedResult } = await agent.get({ linkedId: 'order-42' });
```

Send only `requestId` (or `sealedResult`) to your backend and look the result up there. Never trust a `visitorId` sent by the browser.

```sh
curl -H "Auth-API-Key: $API_KEY" https://your-site.example/events/<requestId>
curl -H "Auth-API-Key: $API_KEY" "https://your-site.example/visitors/<visitorId>?limit=50"
```

The event holds `visitorId`, `method` (`stored` | `fuzzy` | `new`), `confidence.score`, `ip`, `ja4`, `userAgent`,
`bot` (BotD verdict recomputed on the server), `tampering` (BotD missing, UA header differs from the browser, a browser UA over a
TLS client that offers no ALPN, platform mismatch), `linkedId`, `tag` and the hashed signals. Decrypt a sealed result with `unseal()` from
`src/seal.js` (accepts several keys for rotation) and check webhooks with `verifyWebhook()`.

## How a visitor is identified

1. **Stored ID.** The signed token lives in an httpOnly cookie, `localStorage` and IndexedDB. Any valid copy wins (`method: stored`).
2. **Fuzzy match.** With no token: candidates are visitors seen in the last 30 days from the same IPv4 /24 (IPv6 /64) or with the
   same stable JA4. Each signal is hashed; similarity is the weighted share of equal signals (canvas, WebGL, audio and fonts weigh
   most; timezone, language and screen weigh little). A different browser family never matches. Score ≥ 0.85 reuses the old ID.
3. **New ID** otherwise, confidence = 1 − best score.

JA4 follows the FoxIO spec, including ignoring GREASE inside signature_algorithms (upstream fix d66336ef, checked against their
`sigalg-grease` capture). Matching uses only the part a browser keeps across connections (`ja4Stable`: version, SNI flag, cipher
count and hash, ALPN), because session resumption adds extensions.

## Tests

`npm test` runs unit and server tests. `test/e2e.test.js` drives real Microsoft Edge through `playwright-core` over HTTPS:
same profile, cookie cleared (restored from localStorage), cookie and localStorage cleared (restored from IndexedDB), fresh context with a different timezone, locale and window
size (fuzzy match), a context with spoofed canvas/WebGL/audio/CPU (new visitor), and a non-automated browser (not flagged as a
bot). It is skipped when Edge is not installed.

## Not covered (compared with Fingerprint Pro)

- No ASN, geolocation, VPN, proxy or Tor detection (would need GeoLite2/ASN data), no HTTP/2 fingerprint, no TCP/p0f signals.
- No incognito detection, no machine-learned matching; weights and the 0.85 threshold are hand-set and only tested on the cases above.
  Real-world accuracy is not measured. Identical devices (same iPhone model and iOS) look alike; Safari, Firefox and Brave
  randomise or reduce several signals.
- Single-node SQLite store, no rate limiting, no data-retention job.

## Legal

Fingerprinting is personal-data processing under GDPR and Vietnamese personal-data protection law: state the purpose (fraud prevention),
get consent where required, set a retention period and let users ask for deletion.
