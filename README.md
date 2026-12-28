# visitorprint

Self-hosted visitor identification in the style of Fingerprint Pro, built from open-source parts:
FingerprintJS v5 and BotD (both MIT) in the browser, a JA4 TLS fingerprint taken from the raw ClientHello on the server
(or HTTP/2 + JA4 from [fingerproxy](https://github.com/wi1dcard/fingerproxy), Apache-2.0, a separate binary), ASN data from MaxMind-format databases, VPN / Tor /
hosting / iCloud Private Relay ranges from free IP lists, the TCP-stack OS from a [p0f](https://lcamtuf.coredump.cx/p0f3/) daemon,
a persistent signed visitor ID, and fuzzy matching on the backend in SQLite or Postgres. Packaged in three parts, as
Fingerprint Pro is, with the server hosted by you: an npm package (the browser agent, the server and the backend calls), a
Swift package for iOS apps and an Android library. Node 26 standard library (`node:sqlite`,
`node:tls`) plus four MIT packages: the two FingerprintJS libraries, `mmdb-lib` and `pg`. Tested on Node 26 with Microsoft Edge 159, Brave 1.101,
Firefox 159 and Playwright WebKit, and by hand on Safari 26.6.2 (macOS), iOS 26.5 Safari (Simulator), a physical iPhone (iOS 27.3 Safari)
and an Android phone (Android 11: Chrome 159 and Mi Browser).

## Run

```sh
npm install git+https://github.com/X-Solutions-vn/visitorprint.git#v0.1.1   # or, in a checkout: npm install
# Once: two random secrets in .env. Keep the file and keep it out of git: a new TOKEN_SECRET voids every visitor ID stored in a browser.
node -p "['TOKEN_SECRET', 'API_KEY'].map(name => name + '=' + require('crypto').randomBytes(32).toString('hex')).join('\n')" > .env
TLS_KEY=key.pem TLS_CERT=cert.pem \
node --env-file=.env node_modules/visitorprint/src/server.js   # in a checkout: src/server.js; https://0.0.0.0:8443, demo page at /
```

With the variables already in the environment, `npx visitorprint` starts it too. `#v0.1.1` keeps you on that release; a commit in its place works as
well, and without it you get the newest `main`.

Or start it inside a Node backend (an ES module, or CommonJS with `require('visitorprint/server')`), with the variables below as
options of `createServer`:

```js
import { createServer, openStore } from 'visitorprint/server';
const fp = createServer({ store: openStore('visitorprint.db'), tokenSecret: process.env.TOKEN_SECRET, apiKey: process.env.API_KEY });
await fp.listen(8080, '0.0.0.0');                 // its own port, or mounted under a path of the backend's server:
app.use('/fp', fp.handler);                       // Express, before any body parser; with node:http, cut /fp off req.url
```

Mounted, the backend's server owns the connections, so the server cannot read the TLS ClientHello itself: JA4 comes only from
fingerproxy or `ja4Header`. Its `requestTimeout` counts too: Node's 5 minutes let one address keep hundreds of MB of unfinished requests in
memory, so lower it as far as the backend's uploads allow (`listen` uses 30 s). `openPgStore(url)` (Postgres), `openGeo` and `openP0f` come from `visitorprint/server` as well.

Or in a container (runs as the user `node`, uid 1000; the database is in `/data`):

```sh
docker run -d --restart unless-stopped -p 8080:8080 -v visitorprint:/data --env-file .env ghcr.io/x-solutions-vn/visitorprint:0.1.1   # .env as above
```

The image is for amd64 and arm64. To build it yourself: `docker build -t visitorprint .` in a checkout.

Behind a reverse proxy add `-e TRUST_PROXY=1`. For TLS mount the PEM files (readable by uid 1000), set `TLS_KEY` and `TLS_CERT` to their paths in
the container and publish 8443. With `DATABASE_URL` no volume is needed.

`GET /health` (or `HEAD`) needs no key and answers `200` while the database answers, `500` or nothing in time otherwise. The image's `HEALTHCHECK` asks it;
point an uptime monitor or load balancer at it as well. It does not test writing, so a full disk does not show there.

| Variable | Meaning |
| --- | --- |
| `TOKEN_SECRET` (required) | HMAC key for the visitor token stored in the browser and for device IDs; to change it see `TOKEN_SECRET_OLD` |
| `TOKEN_SECRET_OLD` | previous secret while rotating `TOKEN_SECRET`: tokens and device IDs made with it are accepted and move to the new one on the next visit; remove it once visitors had time to return (a year at most, the life of the cookie). If the old secret leaked, do not set it: whoever has it could make valid tokens |
| `FULL_URL=1` | keep the query and fragment of page URLs in events; by default they are cut because they can hold reset tokens or e-mail addresses |
| `API_KEY` (required) | value of the `Auth-API-Key` header for the Server API |
| `TLS_KEY`, `TLS_CERT` | PEM files. With TLS the server reads the ClientHello itself and records JA4; without it, plain HTTP on 8080. Read once at start: restart the server after renewing the certificate |
| `SEAL_KEY` | base64 32-byte AES key: the browser gets an encrypted `sealedResult`; open it with `unsealEventsResponse` from this package (see Use). Encrypted as Fingerprint Pro does it but marked with another header, so Fingerprint's own SDKs refuse it |
| `WEBHOOK_URL`, `WEBHOOK_SECRET` | an `http://` or `https://` address without a user name or password: POST every event there, signed `fpjs-event-signature: v1=<hmac-sha256>`; a delivery that fails (no 2xx within 10 s; a redirect is not followed and counts as failed) is retried after 1 s, 5 s, 30 s, 5 min and 1 h, then logged. While 100 deliveries are still waiting for an answer, further events are sent a minute later, up to 100 at a time. Pending deliveries are kept in the database, so a restart does not lose them; one can arrive twice, so ignore a `requestId` you already have |
| `TRUST_PROXY=n` | `n` reverse proxies sit in front: the client IP is the `n`-th `X-Forwarded-For` entry from the right (1 behind Cloudflare or a cloudflared tunnel); a port in the entry (`203.0.113.9:5000`) is dropped |
| `FINGERPROXY=1` | behind fingerproxy: JA4 from `X-JA4-Fingerprint`, HTTP/2 fingerprint from `X-HTTP2-Fingerprint` (implies one proxy) |
| `JA4_HEADER` | with `TRUST_PROXY`, the header the edge puts the client's JA4 in; name only one the edge always overwrites (see [Network signals](docs/signals.md#network-signals)). Unset: no JA4 header is read |
| `GEO_DB` | comma-separated MaxMind-format `.mmdb` files: GeoLite2-ASN + GeoLite2-Country or -City, or the free [DB-IP Lite](https://db-ip.com/db/lite.php) ASN + Country (CC-BY-4.0, credit DB-IP); optionally GeoIP2-Anonymous-IP |
| `IP_LISTS` | comma-separated `flag=file` pairs of free IP lists (one address or CIDR per line; see Network signals): `tor_exit_node`, `anonymous_vpn`, `hosting_provider`, `public_proxy`, `residential_proxy` join `ipInfo.anonymous`; `relay` sets `ipInfo.relay`; `email_spam`, `attack_source` join `ipInfo.blocklist` (see Smart signals) |
| `P0F_SOCKET` | API socket of a p0f 3 daemon on this host (`p0f -i <iface> -s /run/p0f.sock`, as root, Linux only) |
| `JA4PLUS=1` | record `ja4h` and, on Linux, `ja4t` (FoxIO License 1.1: non-commercial use only, see Network signals). Not behind a proxy |
| `DATABASE_URL` | `postgres://user:password@host:5432/db`: keep events in Postgres (the table is created on start), so several server processes can share them. Without it, SQLite |
| `DB_FILE`, `PORT`, `HOST` | defaults `visitorprint.db` (SQLite, one process), 8443/8080, `0.0.0.0`. SQLite runs in WAL mode: keep the file on a local disk, and back it up with its -wal file or with sqlite3 .backup |
| `RATE_LIMIT` | identify calls per minute per client IP (an IPv6 /64 counts as one); past it `429` with `retry-after: 60`. Default 600; 0: no limit, also none per day. Behind a proxy set `TRUST_PROXY`, else all visitors count as one address |
| `DAILY_LIMIT` | the same per day (24 hours from the first call), so that one address cannot fill the disk; past it `429` with the seconds left in `retry-after`. Default 50,000; 0: no daily limit. A visit of Edge takes about 3.3 KB, the largest one a client can make up 25 KB: 1.3 GB a day from one address that floods, 2.5 GB at most. Raise it for a busy site whose visitors share addresses (a mobile carrier). Option `dailyLimit` of `createServer` |
| `HIGH_ACTIVITY` | more events of one visitor in 24 hours than this sets `highActivity` (default 100, at most 10,000: past that the day is not counted; 0 turns it off) |
| `RETENTION_DAYS` | events older than this are deleted at start and every hour by `createServer` (option `retentionDays`), also when only its handler is mounted. Default 90; 0 keeps all events. A computer without its stored ID is recognised on its own network only as long as its events are kept |
| `MATCH_LINKED_ID=1` | `linkedId` is the signed-in account: a visitor without its stored ID is also looked for among the account's earlier visits, on any network (see How a visitor is identified). Leave it off when `linkedId` is an order or session number. Option `matchLinkedId` of `createServer` |

A value the server cannot use (`RATE_LIMIT=abc`, `RETENTION_DAYS=7d`, `TLS_KEY` without `TLS_CERT`, a `SEAL_KEY` of another length) stops it at start with a message that names it; `createServer` throws a `TypeError`. A request that fails inside the server is answered `500`, and its reason goes to stderr.

Versions before `RETENTION_DAYS` existed kept all events: the first start after upgrading from one deletes those older than 90 days unless `RETENTION_DAYS` is set. A visitor ID, its first and last visit, HMACs of its device IDs and hashes of its last hardware signals (see `hardwareChangedAt`) are kept for a year after its last visit (longer if `RETENTION_DAYS` is), so a returning browser or app keeps its `visitorId`.

A SQLite file from an older version keeps its 4 KB pages (one Edge visit event measured 4,370 bytes per event against 3,013 with 8 KB) and still holds data deleted before the upgrade. To convert it once, stop the server, back up the file and run:

```sh
sqlite3 visitorprint.db "PRAGMA journal_mode=DELETE; PRAGMA page_size=8192; VACUUM;"
```

Conversion needs free disk space of up to twice the file size. The file never shrinks by itself; freed space is used again. New SQLite files use 8 KB pages; deleted data is overwritten (`secure_delete`) and removed from the -wal file.

## Use

Safari deletes localStorage and IndexedDB after 7 days without interaction with the site, and caps cookies at 7 days when the server is reached through a CNAME to another party or an IP address of another party ([WebKit tracking prevention](https://webkit.org/tracking-prevention/)): serve visitorprint from the site’s own origin or proxy path, not such a subdomain.

In the page, served from the same origin as the server (directly, or through a reverse-proxy path such as `/fp`; there is no CORS,
and a first-party origin keeps the cookie from being blocked as third-party):

```js
import { load } from '/agent.js';                 // behind a proxy: import from '/fp/agent.js'
const agent = await load();                       // behind a proxy: load({ endpoint: '/fp' })
const { requestId, visitorId, visitorFound, confidence, sealedResult } = await agent.get({ linkedId: 'order-42' });
```

`get()` rejects when the server answers with an error, cannot be reached or has not answered within 10 s (browsers from before mid-2022, such as Safari 15, keep waiting).

From the npm package, in a page built with a bundler, as with `@fingerprintjs/fingerprintjs-pro` (its other options, such as
`apiKey` and `region`, are ignored). The agent still loads FingerprintJS and BotD from the server at `endpoint`, as
Fingerprint's npm agent downloads its code (checked with esbuild and Vite, which leave those two imports alone):

```js
import FingerprintJS from 'visitorprint/agent';
const agent = await FingerprintJS.load({ endpoint: '/fp' });
```

Optional `load({ frame: 'https://<another domain>/frame.html' })` turns on incognito detection for Chromium browsers:
`public/frame.html` served from another site (a different registrable domain, e.g. this server under a second domain; see Incognito in [Network signals](docs/signals.md#network-signals)).

The scripts go out with brotli or gzip and an ETag. Measured in Edge 159: a first visit downloads 41 KB (168 KB uncompressed,
as before), a reload 0.6 KB (the page; the three scripts answer 304 Not Modified).

The agent sends the canvas and the WebGL extension list as hashes (the server only ever compared their hashes), so the identify request of Edge 159 is 6 KB instead of 38 KB. Without `crypto.subtle` (a page over plain HTTP) it sends them whole; the server takes both.

Send only `requestId` (or `sealedResult`) to your backend and look the result up there. Never trust a `visitorId` sent by the browser.
The backend calls carry the names of Fingerprint's Node Server API SDK v6 (`@fingerprintjs/fingerprintjs-pro-server-api`), which
uses the same routes, with the server's URL in place of a region. The events are visitorprint's (below), flat
(`event.visitorId`), not Fingerprint's (`event.products.identification.data.visitorId`):

```js
import { FingerprintJsServerApiClient, RequestError, unsealEventsResponse, isValidWebhookSignature } from 'visitorprint';
const client = new FingerprintJsServerApiClient({ endpoint: 'https://your-site.example/fp', apiKey: process.env.API_KEY });
const event = await client.getEvent(requestId);   // also updateEvent(body, requestId), searchEvents(filter),
                                                  // getVisits(visitorId, { limit }), deleteVisitorData(visitorId)
const sealed = await unsealEventsResponse(sealedResult, [{ key: Buffer.from(process.env.SEAL_KEY, 'base64'), algorithm: 'aes-256-gcm' }]);
const valid = isValidWebhookSignature({ header: req.headers['fpjs-event-signature'], data: rawBody, secret });
```

A failed call throws `RequestError` (`statusCode`; `errorCode`: the server's `error`, such as `not_found` or
`invalid_request`; `responseBody`), and `TooManyRequestsError` with `retryAfter` in seconds on a 429. Every entry point ships
TypeScript types.

### Apps

An app is identified by the IDs its platform keeps for it. Two libraries send them, without dependencies: one for Android
(API 21 and later, `sdk/android`) and one for iOS (15 and later, the Swift package at the repository's root).

Android: download [visitorprint-0.1.1.aar](https://github.com/X-Solutions-vn/visitorprint/releases/download/v0.1.1/visitorprint-0.1.1.aar) into the
`libs` folder of the app's module and add it there; its manifest brings the `INTERNET` permission.

```kotlin
dependencies { implementation(files("libs/visitorprint-0.1.1.aar")) }
```

To take it from Maven instead, publish it with `./gradlew publishToMavenLocal` in `sdk/android` (or `publish` with a repository of your own added to
`build.gradle.kts`) and depend on `vn.xsolutions.visitorprint:visitorprint:0.1.1`.

```java
VisitorPrint.Result r = VisitorPrint.identify(context, "https://your-site.example", "order-42"); // off the main thread
```

iOS: in Xcode, File > Add Package Dependencies with this repository's URL; in a package,
`.package(url: "https://github.com/X-Solutions-vn/visitorprint.git", exact: "0.1.1")` and `.product(name: "VisitorPrint", package: "visitorprint")`.

```swift
import VisitorPrint
let r = try await VisitorPrint.identify(endpoint: URL(string: "https://your-site.example")!, linkedId: "order-42")
```

Each sends the IDs below with the token of the last answer, keeps the new token (Android: a file in `getNoBackupFilesDir()`,
left out of Auto Backup; iOS: the Keychain, this device only) and returns `requestId`, `visitorId`, `visitorFound`,
`confidence` and `sealedResult`. On iOS neither `identifierForVendor` nor the Keychain can be read after a restart until the
first unlock: `identify` then throws `VisitorPrint.Locked` rather than make a new visitor. An app can also post to `/identify` itself,
with `content-type: application/json` (anything else is answered `415`, so that another site's form cannot set a visitor's cookie):

```json
{ "components": {}, "device": { "mediaDrmId": "<hex>", "androidId": "<hex>", "idfv": "<UUID>" }, "stored": ["<token>"] }
```

- Android: `mediaDrmId` is the SHA-256 (hex) of `MediaDrm(<Widevine UUID>).getPropertyByteArray(MediaDrm.PROPERTY_DEVICE_UNIQUE_ID)`,
  as in `fingerprintjs-android` (MIT); `androidId` is `Settings.Secure.ANDROID_ID`. iOS: `idfv` is
  `UIDevice.current.identifierForVendor?.uuidString`. Send what you have; the first of `mediaDrmId`, `androidId`, `idfv` that
  is a real ID keys the device (8 to 256 characters of letters, digits and `+/=:.-`, not one repeated character such as an
  all-zero UUID). `identifierForVendor` is nil after a restart until the first unlock, and a call with neither an ID nor a
  token makes a new visitor: wait for the unlock.
- Keep the `token` from the answer and send it in `stored`: it wins as in a browser (`method: stored`). Without it (the app
  was reinstalled or its data cleared), the device ID finds the visitor (`method: device`, confidence 1).
- Apps of one company on one phone: the MediaDrm ID can differ per package (it did on a Redmi Note 8 Pro), but Android 8 and
  later give apps signed with the same key the same Android ID. When the device ID finds no visitor, the Android ID is looked
  up as well, so a second app signed with the first one's key joins its visitor; signed with another key it is another
  visitor. On Google Play, choose "Use the same key as another app in this developer account" when setting up its app
  signing. Visitors are found, never merged: two apps that each got a visitorId before this lookup (or before the server
  stored the Android ID, an older version) keep both.
- The server stores an HMAC of each ID with `TOKEN_SECRET` (event fields `deviceKey` and `androidKey`), never the ID itself; both are kept in a table of their own.
- An app is never fuzzy-matched: every unit of a model sends the same signals, and a device ID not seen before is another
  device. BotD runs only in browsers, so a call with `device` is not counted as tampering for lacking it (a script posting
  its own JSON can claim to be an app, as it can forge BotD's data).

What happened after updates, reinstalls and other signing keys on the phones tried: [docs/apps.md](docs/apps.md). Vendors report MediaDrm IDs
shared by several devices of some makers, so a device ID is not proof on its own.

### Server API

```sh
curl -H "Auth-API-Key: $API_KEY" https://your-site.example/events/<requestId>
curl -H "Auth-API-Key: $API_KEY" "https://your-site.example/visitors/<visitorId>?limit=50"
curl -H "Auth-API-Key: $API_KEY" "https://your-site.example/events/search?limit=20&vpn=true&min_suspect_score=10"
curl -X PUT -H "Auth-API-Key: $API_KEY" -d '{"linkedId":"order-42","tag":{"note":"chargeback"},"suspect":true}' https://your-site.example/events/<requestId>
curl -X DELETE -H "Auth-API-Key: $API_KEY" https://your-site.example/visitors/<visitorId>
```

The event holds `firstSeenAt` and `lastSeenAt` (Unix ms of the visitor’s first and latest visit before this one; null for a new visitor), `url` (without query and fragment; see `FULL_URL`), `visitorId`, `method` (`stored` | `device` | `fuzzy` | `new`), `confidence.score`, `verified`, `hardwareChangedAt`, `ip`, `ja4`, `http2`, `headerOrder` (these three and `userAgent` up to 1,024 characters), `ja4h` and `ja4t` (with `JA4PLUS=1`),
`ipInfo` (ASN, country, anonymous-IP flags, `relay`, `blocklist`), `tcp` (p0f's OS guess), `vpn`, `incognito`, `userAgent`, `bot` (BotD verdict recomputed on the server),
`tampering` (BotD missing, UA header differs from the browser, a browser UA over a TLS client that offers no ALPN, platform
mismatch, HTTP/2 stack of another browser than the UA claims; an iPhone showing the desktop site and iPadOS Safari send a
Mac User-Agent and pass), the Smart signals below, `linkedId`, `tag`, `suspect` (once set through the API) and the hashed
signals. Decrypt a sealed result with `unsealEventsResponse` (accepts several keys for rotation) and check webhooks
with `isValidWebhookSignature`, both from `visitorprint` (see the example above).

The write and search calls follow Fingerprint's Server API v3:

- `GET /events/search` needs `limit` (at most 100 per page) and takes `visitor_id`, `linked_id`, `ip_address` (CIDR),
  `bot` (`all`, `good`, `bad`, `none`), `start` and `end` (Unix ms, exclusive; neither = the last 7 days), `reverse`,
  `suspect`, `min_suspect_score`, and `true` or `false` for `vpn`, `virtual_machine`, `tampering`, `anti_detect_browser`,
  `incognito`, `privacy_settings`, `ip_blocklist`, `datacenter`, `developer_tools` and `proxy` (events without that signal
  are left out). Newest first; the answer's `paginationKey` is the next page's `pagination_key`. A bad parameter gets
  `400 {"error":"invalid_request","message":…}` with Fingerprint's message (`invalid limit`, `invalid ip address`, …). A path that cannot be decoded gets `400 invalid_request`.
- `PUT /events/<requestId>` with any of `linkedId` (up to 256 characters), `tag` (an object, up to 16 KB and 100 levels deep) and `suspect`
  (a boolean, for the `suspect` filter) changes an event up to 10 days old: `200 {}`; another key or type `400`; an unknown
  or older event `404`.
- `DELETE /visitors/<visitorId>` deletes the visitor with its events and device IDs (`200 {}` also when its events were already purged, `404` when there is none). The token then names no visitor.

## How a visitor is identified

1. **Stored ID.** A signed token in an httpOnly cookie, `localStorage` and IndexedDB; any valid copy wins. An app without its token is found by its device ID.
2. **Fuzzy match.** Without a token the visit is compared with earlier ones of the same network (phones: the same address) and, for computers with
   almost every signal equal, of the same ASN or TLS fingerprint. Other hardware never matches.
3. **New ID** otherwise.

`verified` is `false` when only similarity links the visit to the visitor. For anything that needs proof (skipping a login step, a payout) require
`verified: true`, and ask for the password when `hardwareChangedAt` is newer than the last login: a copied token counts as verified.

The rules, thresholds and reasons: [docs/matching.md](docs/matching.md).

## Accuracy

On the public FP-Stalker dataset, with cookie and storage wiped before every visit, 82.0% of returning visits get their visitorId back, 1.8% another
browser's and 16.3% a new one. A browser that keeps its storage keeps its ID, so this is the worst case. Live traffic was not measured; once a server has
visits, `node bench/live.mjs visitorprint.db` does it. Method, other settings and 134 single situations: [docs/matching.md](docs/matching.md#accuracy).

## Network signals

JA4, HTTP/2 and header order, JA4H and JA4T (off by default for their licence), ASN and VPN, p0f and incognito: where each comes from, which free IP lists fit `IP_LISTS`
and what a proxy such as Cloudflare hides or lets through: [docs/signals.md](docs/signals.md#network-signals).

## Smart signals

Every event carries `velocity`, `highActivity`, `virtualMachine`, `developerTools`, `privacySettings`, `antiDetectBrowser`, `tor`, `proxy`,
`ipBlocklist`, `behavior` and `suspectScore`: [docs/signals.md](docs/signals.md#smart-signals).

## Performance

On one PC with 300,000 events, one server process answered 2,760-3,010 returning and 1,430-1,530 new visits a second on SQLite. Postgres, several
processes and crowded networks: [docs/performance.md](docs/performance.md).

## Tests

`npm test`; what each file covers and needs: [docs/tests.md](docs/tests.md).

## Not covered

What Fingerprint Pro has and this does not, and what was never tried: [docs/limits.md](docs/limits.md). The main ones: no machine-learned matching, phones of one model behind one address merge
once they lost their stored ID, and signals come from the browser, so they can be forged.

## Legal

Fingerprinting is personal-data processing under GDPR and Vietnamese personal-data protection law: state the purpose (fraud prevention),
get consent where required, set a retention period (`RETENTION_DAYS`) and let users ask for deletion (`DELETE /visitors/<visitorId>`).

- Vietnam’s Law 91/2025/QH15 on personal data protection is in force since 1 January 2026 ([law text](https://static3.luatvietnam.vn/uploaded/vietlawfile/2025/7/91_2025_qh15_incom_110725173542.pdf)).
- Hashes and HMACs here remain personal data: they single out a browser, and Article 12 says encrypted personal data stays personal data.
- Article 19 allows necessary processing to protect legitimate interests against infringement, but the operator must prove that case. Ask a lawyer whether this fraud prevention qualifies.
- Article 14 requires deletion that prevents restoration. SQLite files are covered above; on Postgres, deleted rows stay in files until `VACUUM` reuses the space. Database backups and webhook receivers keep their own copies; delete there too.

Not legal advice.

## Security

Report a vulnerability privately, not in an issue: [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE), except `src/ja4plus.js` (JA4H and JA4T, off by default): FoxIO License 1.1, non-commercial use only. To use visitorprint in a paid
product, leave `JA4PLUS` unset or get a licence from FoxIO. The npm packages it installs are MIT or ISC. Some test data comes from others; [NOTICE](NOTICE) lists it.
