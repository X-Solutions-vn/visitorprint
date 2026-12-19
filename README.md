# visitorprint

Self-hosted visitor identification in the style of Fingerprint Pro, built from open-source parts:
FingerprintJS v5 and BotD (both MIT) in the browser, a JA4 TLS fingerprint taken from the raw ClientHello on the server
(or HTTP/2 + JA4 from [fingerproxy](https://github.com/wi1dcard/fingerproxy)), ASN / VPN data from MaxMind databases, the
TCP-stack OS from a [p0f](https://lcamtuf.coredump.cx/p0f3/) daemon,
a persistent signed visitor ID, and fuzzy matching on the backend. Node 26 standard library (`node:sqlite`, `node:tls`) plus
three MIT packages: the two FingerprintJS libraries and `mmdb-lib`. Tested on Node 26 with Microsoft Edge 159, Firefox 159 and
Playwright WebKit, and by hand on Safari 26.6.2 (macOS) and iOS 26.5 Safari (Simulator).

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
| `TRUST_PROXY=n` | `n` reverse proxies sit in front: the client IP is the `n`-th `X-Forwarded-For` entry from the right, JA4 comes from `x-ja4` |
| `FINGERPROXY=1` | behind fingerproxy: JA4 from `X-JA4-Fingerprint`, HTTP/2 fingerprint from `X-HTTP2-Fingerprint` (implies one proxy) |
| `GEO_DB` | comma-separated MaxMind-format `.mmdb` files: GeoLite2-ASN + GeoLite2-Country or -City, or the free [DB-IP Lite](https://db-ip.com/db/lite.php) ASN + Country (CC-BY-4.0, credit DB-IP); optionally GeoIP2-Anonymous-IP |
| `P0F_SOCKET` | API socket of a p0f 3 daemon on this host (`p0f -i <iface> -s /run/p0f.sock`, as root, Linux only) |
| `DB_FILE`, `PORT`, `HOST` | defaults `visitorprint.db`, 8443/8080, `0.0.0.0` |

## Use

In the page, served from the same origin as the server (directly, or through a reverse-proxy path such as `/fp`; there is no CORS,
and a first-party origin keeps the cookie from being blocked as third-party):

```js
import { load } from '/agent.js';                 // behind a proxy: import from '/fp/agent.js'
const agent = await load();                       // behind a proxy: load({ endpoint: '/fp' })
const { requestId, visitorId, visitorFound, confidence, sealedResult } = await agent.get({ linkedId: 'order-42' });
```

Optional `load({ frame: 'https://<another domain>/frame.html' })` turns on incognito detection for Chromium browsers:
`public/frame.html` served from another site (a different registrable domain, e.g. this server under a second domain; see Incognito below).

Send only `requestId` (or `sealedResult`) to your backend and look the result up there. Never trust a `visitorId` sent by the browser.

```sh
curl -H "Auth-API-Key: $API_KEY" https://your-site.example/events/<requestId>
curl -H "Auth-API-Key: $API_KEY" "https://your-site.example/visitors/<visitorId>?limit=50"
```

The event holds `visitorId`, `method` (`stored` | `fuzzy` | `new`), `confidence.score`, `ip`, `ja4`, `http2`, `headerOrder`,
`ipInfo` (ASN, country, anonymous-IP flags), `tcp` (p0f's OS guess), `vpn`, `incognito`, `userAgent`, `bot` (BotD verdict recomputed on the server),
`tampering` (BotD missing, UA header differs from the browser, a browser UA over a TLS client that offers no ALPN, platform
mismatch, HTTP/2 stack of another browser than the UA claims), `linkedId`, `tag` and the hashed signals. Decrypt a sealed result with `unseal()` from
`src/seal.js` (accepts several keys for rotation) and check webhooks with `verifyWebhook()`.

## How a visitor is identified

1. **Stored ID.** The signed token lives in an httpOnly cookie, `localStorage` and IndexedDB. Any valid copy wins (`method: stored`).
2. **Fuzzy match.** With no token: candidates are visitors seen in the last 30 days from the same IPv4 /24 (IPv6 /64), the same
   ASN or the same stable JA4 (closest network first). Each signal is hashed; similarity is the weighted share of equal signals
   (canvas, WebGL, audio and fonts weigh most; timezone, language and screen weigh little). The best of each candidate's last 3 matching visits counts. A different browser family never matches.
   Score ≥ 0.85 reuses the old ID.
3. **New ID** otherwise, confidence = 1 − best score.

## Network signals

- **JA4** follows the FoxIO spec; GREASE inside signature_algorithms is ignored as in upstream fix d66336ef (checked against
  FoxIO's `sigalg-grease` capture). On live Firefox 159 and WebKit ClientHellos it equals fingerproxy 1.2.3's value. On Edge it
  differs: fingerproxy keeps the GREASE sigalg, so its JA4 changes from connection to connection. Matching uses only the part
  a browser keeps across connections (`ja4Stable`: version, SNI flag, cipher count and hash, ALPN), because session resumption
  adds extensions; that part is the same either way.
- **HTTP/2** (fingerproxy, Akamai format): SETTINGS, WINDOW_UPDATE and pseudo-header order are a signal; PRIORITY is dropped
  because it grows with every stream. Pseudo-header order differs per engine (Edge `m,a,s,p`, Firefox `m,p,a,s`, WebKit `m,s,a,p`).
- **Header order** is recorded only without a proxy (a Go proxy rewrites it).
- **ASN / VPN**: `vpn.methods.timezoneMismatch` is set when the browser clock fits no timezone of the IP's country;
  `publicVPN` comes from the Anonymous-IP database (a paid MaxMind product; the free GeoLite2 has no VPN data).
- **TCP / p0f**: p0f (LGPL-2.1, a separate process) watches the interface where clients connect, so it runs on the edge host
  next to the server; behind a proxy it is asked about the forwarded client address. `vpn.methods.osMismatch` is true when the
  OS family of the TCP stack differs from the User-Agent's (a Windows UA over a Linux stack: a proxy, VPN server or spoofed UA;
  Android counts as Linux, iPadOS as Apple). p0f answers per address, not per connection, so when it has seen another OS or IP
  sharing there, the check is skipped (`null`). Checked with p0f 3.09b in WSL: Edge on Windows is seen as Windows (no mismatch),
  a Windows UA sent from Linux is a mismatch, and a Windows SYN from an address that had sent Linux traffic is flagged as a
  change. p0f also flagged a single Linux client as changed (reason `tstamp port`), so expect some `null`. Its API socket
  does not work on Windows. Over the Internet (SYNs captured on a cloud VM, read with `p0f -r`): Windows 11 came out as
  Windows, Android 11 and Linux as Linux, each correct. But all three sat behind one home NAT, so p0f flagged the address as
  changed (`os_diff`) and the check is skipped for it, which is the designed outcome for a shared address.
- **Incognito**: the agent reports `true` when the browser refuses the origin-private file system, as Firefox private windows
  and WebKit private sessions do (verified on Firefox 159 and Playwright WebKit, and by hand on Safari 26.6.2 in a macOS 26.7 VM
  and on iOS 26.5 Safari in the iOS Simulator: normal `false`, Private `true` with the same visitor ID). Chromium incognito and Edge InPrivate allow it and show no difference in storage
  quota either; what differs is that they block third-party cookies, so a frame from another site gets no storage access.
  With `frame` set, the agent asks that frame (Chromium only, not Brave, which blocks them by default): no access = `true`;
  no answer within a second of `get()` = `null`.
  A user who blocks third-party cookies in a normal window also gets `true`. Without `frame`, Chromium browsers get `null`.
  Measured on Edge 159 InPrivate (end-to-end test) and Chromium 147 incognito. Firefox private windows still grant the frame
  access and WebKit never does, so neither is asked.

## Tests

`npm test` runs unit and server tests (the network tests use the test databases published in
[maxmind/MaxMind-DB](https://github.com/maxmind/MaxMind-DB), Apache-2.0 or MIT, copied to `test/fixtures`, and a fake p0f).
With `GEO_DB=asn.mmdb,country.mmdb` it also checks real databases (passes with DB-IP Lite 2026-12).
`test/e2e.test.js` drives real Microsoft Edge through `playwright-core` over HTTPS: same profile, cookie cleared (restored from
localStorage), cookie and localStorage cleared (restored from IndexedDB), fresh context with a different timezone, locale and
window size (fuzzy match), a context with spoofed canvas/WebGL/audio/CPU (new visitor), an InPrivate window (incognito with a
frame on 127.0.0.1, same visitor) and a non-automated browser (not flagged as a bot). It is skipped when Edge is not installed. `test/proxy.e2e.test.js` puts the real fingerproxy binary in front
(`FINGERPROXY_BIN=/path/to/fingerproxy`) and checks JA4, HTTP/2 and incognito with Edge, Firefox (normal and private) and WebKit
(on-disk profile and private session), that each private window keeps its browser's visitor ID and that engines are never
merged; browsers that are not installed are skipped. `test/p0f.e2e.test.js` asks a real p0f (`P0F_SOCKET`, Linux).

## Not covered (compared with Fingerprint Pro)

- No machine-learned matching; weights and the 0.85 threshold are hand-set and only tested on the cases above.
  Real-world accuracy is not measured. On one PC, Edge, Firefox and WebKit each re-identified themselves in fresh contexts,
  after a timezone/locale/window change (scores 0.88-0.93) and in private windows (Firefox 0.91-0.93), and were never merged
  with each other. A visitor whose signals differ by more than 15% from each of their last 3 visits gets a new ID.
  Identical devices (same iPhone model and iOS) look alike; Safari, Firefox and Brave
  randomise or reduce several signals. FingerprintJS skips canvas and audio on Safari 17+, so Safari visitors are told apart
  by fewer signals (a Safari Private window had every signal equal to the normal window). In the iOS Simulator, which runs on
  the Mac's hardware, an iPhone 17 Pro and an iPhone 17e had all 37 signals equal and got one visitor ID; FingerprintJS also
  leaves out screen size on Safari 17+. Expect iPhones of one model on one network to merge when they have no stored ID.
  A physical iPhone was not tried. Incognito on Chromium needs a second domain and cannot be told apart from blocked
  third-party cookies. The VPN-range check needs the paid GeoIP2 Anonymous-IP database; only its test file was tried.
- Single-node SQLite store (the source design suggests Postgres; the queries are plain SQL with window functions), no rate
  limiting, no data-retention job.

## Legal

Fingerprinting is personal-data processing under GDPR and Vietnamese personal-data protection law: state the purpose (fraud prevention),
get consent where required, set a retention period and let users ask for deletion.
