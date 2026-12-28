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
npm install <path or git URL of this repository>   # or, in a checkout: npm install
TOKEN_SECRET=change-me API_KEY=change-me \
TLS_KEY=key.pem TLS_CERT=cert.pem \
npx visitorprint                   # in a checkout: node src/server.js; https://0.0.0.0:8443, demo page at /
```

Or start it inside a Node backend (an ES module, or CommonJS with `require('visitorprint/server')`), with the variables below as
options of `createServer`:

```js
import { createServer, openStore } from 'visitorprint/server';
const fp = createServer({ store: openStore('visitorprint.db'), tokenSecret: process.env.TOKEN_SECRET, apiKey: process.env.API_KEY });
await fp.listen(8080, '0.0.0.0');                 // its own port, or mounted under a path of the backend's server:
app.use('/fp', fp.handler);                       // Express, before any body parser; with node:http, cut /fp off req.url
```

Mounted, the backend's server owns the connections, so the server cannot read the TLS ClientHello itself: JA4 comes only from
fingerproxy or `ja4Header`. `openPgStore(url)` (Postgres), `openGeo` and `openP0f` come from `visitorprint/server` as well.

Or in a container (runs as the user `node`, uid 1000; the database is in `/data`):

```sh
docker build -t visitorprint .
docker run -d --restart unless-stopped -p 8080:8080 -v visitorprint:/data -e TOKEN_SECRET=change-me -e API_KEY=change-me visitorprint
```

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
| `TLS_KEY`, `TLS_CERT` | PEM files. With TLS the server reads the ClientHello itself and records JA4; without it, plain HTTP on 8080 |
| `SEAL_KEY` | base64 32-byte AES key: the browser gets an encrypted `sealedResult`; open it with `unsealEventsResponse` from this package (see Use). Encrypted as Fingerprint Pro does it but marked with another header, so Fingerprint's own SDKs refuse it |
| `WEBHOOK_URL`, `WEBHOOK_SECRET` | an `http://` or `https://` address without a user name or password: POST every event there, signed `fpjs-event-signature: v1=<hmac-sha256>`; a delivery that fails (no 2xx within 10 s; a redirect is not followed and counts as failed) is retried after 1 s, 5 s, 30 s, 5 min and 1 h, then logged. While 100 deliveries are still waiting for an answer, further events are sent a minute later, up to 100 at a time. Pending deliveries are kept in the database, so a restart does not lose them; one can arrive twice, so ignore a `requestId` you already have |
| `TRUST_PROXY=n` | `n` reverse proxies sit in front: the client IP is the `n`-th `X-Forwarded-For` entry from the right (1 behind Cloudflare or a cloudflared tunnel); a port in the entry (`203.0.113.9:5000`) is dropped |
| `FINGERPROXY=1` | behind fingerproxy: JA4 from `X-JA4-Fingerprint`, HTTP/2 fingerprint from `X-HTTP2-Fingerprint` (implies one proxy) |
| `JA4_HEADER` | with `TRUST_PROXY`, the header the edge puts the client's JA4 in; name only one the edge always overwrites (see Network signals). Unset: no JA4 header is read |
| `GEO_DB` | comma-separated MaxMind-format `.mmdb` files: GeoLite2-ASN + GeoLite2-Country or -City, or the free [DB-IP Lite](https://db-ip.com/db/lite.php) ASN + Country (CC-BY-4.0, credit DB-IP); optionally GeoIP2-Anonymous-IP |
| `IP_LISTS` | comma-separated `flag=file` pairs of free IP lists (one address or CIDR per line; see Network signals): `tor_exit_node`, `anonymous_vpn`, `hosting_provider`, `public_proxy`, `residential_proxy` join `ipInfo.anonymous`; `relay` sets `ipInfo.relay`; `email_spam`, `attack_source` join `ipInfo.blocklist` (see Smart signals) |
| `P0F_SOCKET` | API socket of a p0f 3 daemon on this host (`p0f -i <iface> -s /run/p0f.sock`, as root, Linux only) |
| `JA4PLUS=1` | record `ja4h` and, on Linux, `ja4t` (FoxIO License 1.1: non-commercial use only, see Network signals). Not behind a proxy |
| `DATABASE_URL` | `postgres://user:password@host:5432/db`: keep events in Postgres (the table is created on start), so several server processes can share them. Without it, SQLite |
| `DB_FILE`, `PORT`, `HOST` | defaults `visitorprint.db` (SQLite, one process), 8443/8080, `0.0.0.0`. SQLite runs in WAL mode: keep the file on a local disk, and back it up with its -wal file or with sqlite3 .backup |
| `RATE_LIMIT` | identify calls per minute per client IP (an IPv6 /64 counts as one); past it `429` with `retry-after: 60`. Default 600; 0: no limit. Behind a proxy set `TRUST_PROXY`, else all visitors count as one address |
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

From the npm package, in a page built with a bundler, as with `@fingerprintjs/fingerprintjs-pro` (its other options, such as
`apiKey` and `region`, are ignored). The agent still loads FingerprintJS and BotD from the server at `endpoint`, as
Fingerprint's npm agent downloads its code (checked with esbuild and Vite, which leave those two imports alone):

```js
import FingerprintJS from 'visitorprint/agent';
const agent = await FingerprintJS.load({ endpoint: '/fp' });
```

Optional `load({ frame: 'https://<another domain>/frame.html' })` turns on incognito detection for Chromium browsers:
`public/frame.html` served from another site (a different registrable domain, e.g. this server under a second domain; see Incognito below).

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

Android: publish the library to a Maven repository (`./gradlew publishToMavenLocal` in `sdk/android`, or `publish` with a
repository of your own added to `build.gradle.kts`) and add it to the app; its manifest brings the `INTERNET` permission.

```kotlin
dependencies { implementation("vn.xsolutions.visitorprint:visitorprint:0.1.0") }  // with mavenLocal() (or your repository) in the app's repositories
```

```java
VisitorPrint.Result r = VisitorPrint.identify(context, "https://your-site.example", "order-42"); // off the main thread
```

iOS: in Xcode, File > Add Package Dependencies with this repository's URL; in a package,
`.package(url: "<this repository>", branch: "main")` and `.product(name: "VisitorPrint", package: "visitorprint")`.

```swift
import VisitorPrint
let r = try await VisitorPrint.identify(endpoint: URL(string: "https://your-site.example")!, linkedId: "order-42")
```

Each sends the IDs below with the token of the last answer, keeps the new token (Android: a file in `getNoBackupFilesDir()`,
left out of Auto Backup; iOS: the Keychain, this device only) and returns `requestId`, `visitorId`, `visitorFound`,
`confidence` and `sealedResult`. On iOS neither `identifierForVendor` nor the Keychain can be read after a restart until the
first unlock: `identify` then throws `VisitorPrint.Locked` rather than make a new visitor. An app can also post to `/identify` itself:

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
- Apps of one company on one phone: the MediaDrm ID can differ per package (it did on the Redmi below), but Android 8 and
  later give apps signed with the same key the same Android ID. When the device ID finds no visitor, the Android ID is looked
  up as well, so a second app signed with the first one's key joins its visitor; signed with another key it is another
  visitor. On Google Play, choose "Use the same key as another app in this developer account" when setting up its app
  signing. Visitors are found, never merged: two apps that each got a visitorId before this lookup (or before the server
  stored the Android ID, an older version) keep both.
- The server stores an HMAC of each ID with `TOKEN_SECRET` (event fields `deviceKey` and `androidKey`), never the ID itself; both are kept in a table of their own.
- An app is never fuzzy-matched: every unit of a model sends the same signals, and a device ID not seen before is another
  device. BotD runs only in browsers, so a call with `device` is not counted as tampering for lacking it (a script posting
  its own JSON can claim to be an app, as it can forge BotD's data).

Measured on 2026-12-20 and 2026-12-21 with the checks in `sdk/check` (see Tests). On the Redmi Note 8 Pro (Android 11)
`VisitorPrint.java` in an app installed with adb read the Widevine ID through `MediaDrm` (also once packaged: an app built with
Gradle, taking the library from Maven, got `new`, then `stored`): the first launch was `new`, the next
`stored`, also after an update installed over the app; after an uninstall and reinstall the same visitorId came back
(`device`), also when the reinstalled app was signed with another key. On this phone each package gets its own MediaDrm ID:
the same app under another package name, signed with the same key, sent another MediaDrm ID and the same Android ID, and the
Android ID found the first app's visitor (`device`; before the server looked it up, it got a new visitorId); under a third
package name signed with another key it got another Android ID and another visitorId. Run outside an app (`app_process`)
with MediaDrm failing, as on a phone without Widevine, the Android ID found the visitor the same way, and another Android
ID got another visitorId. On an iPhone 16 Pro Max (iOS 27.3; the app signed with an ad hoc profile and installed with
go-ios) and in the iOS 26.5 Simulator, `VisitorPrint.swift` in an app got `new`, then `stored`; `device` with its
token deleted (on the iPhone also after an update installed over the app); `stored` after a reinstall (the Keychain outlived
the app); after a reinstall with the token deleted, `device` while another app of the same vendor stayed installed; and a new
visitorId once every app of the vendor was removed, as Apple documents for `identifierForVendor`. On the iPhone that other
app kept the ID only if it had been opened once: installed but never opened, three reinstalls out of three got a new
visitorId (the Simulator kept it). Apple also warns that ad hoc and development installs can change the ID, so this may
differ for apps from the App Store. Once packaged, an iPhone app taking the Swift package from a git URL (`branch: "main"`)
got the same: `new`, `stored`, `device` with its token deleted, `stored` after an update and after a reinstall, one visitorId
throughout, read back on the backend with `searchEvents` and `getVisits`. By fingerprintjs-android's stability table the Android ID changes with a factory reset
and the MediaDrm ID usually does not, and both change when the app is repackaged; since Android 8 the Android ID also
differs per signing key. Vendors report MediaDrm IDs shared by several devices of some makers, so a device ID is not proof
on its own.

```sh
curl -H "Auth-API-Key: $API_KEY" https://your-site.example/events/<requestId>
curl -H "Auth-API-Key: $API_KEY" "https://your-site.example/visitors/<visitorId>?limit=50"
curl -H "Auth-API-Key: $API_KEY" "https://your-site.example/events/search?limit=20&vpn=true&min_suspect_score=10"
curl -X PUT -H "Auth-API-Key: $API_KEY" -d '{"linkedId":"order-42","tag":{"note":"chargeback"},"suspect":true}' https://your-site.example/events/<requestId>
curl -X DELETE -H "Auth-API-Key: $API_KEY" https://your-site.example/visitors/<visitorId>
```

The event holds `firstSeenAt` and `lastSeenAt` (Unix ms of the visitor’s first and latest visit before this one; null for a new visitor), `url` (without query and fragment; see `FULL_URL`), `visitorId`, `method` (`stored` | `device` | `fuzzy` | `new`), `confidence.score`, `verified`, `hardwareChangedAt`, `ip`, `ja4`, `http2`, `headerOrder`, `ja4h` and `ja4t` (with `JA4PLUS=1`),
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

1. **Stored ID.** The signed token lives in an httpOnly cookie, `localStorage` and IndexedDB. Any valid copy wins (`method: stored`).
   An app without its token is found by its device ID (`method: device`, see Apps) and goes no further.
2. **Fuzzy match.** With no token: candidates are visitors with stored events (`RETENTION_DAYS`, 90 days by default) from the same IPv4 /24 (IPv6 /64; phones only the
   last 30 days), or in the last 30 days from the same ASN or with the same stable JA4. Each signal is hashed; similarity is the weighted share of equal signals (canvas, WebGL, audio
   and fonts weigh most; timezone, language and screen weigh little). Only signals both visits have are compared, so both must share at least 70% (by weight) of the richer visit’s signals, else a visit sending two or three guessable signals would match anyone on its /24; component names other than FingerprintJS’s own, `phoneScreen` and `moreFonts` are ignored. The best of each candidate's last 3 matching visits
   counts. Another browser family, a phone of another screen width, another graphics card, another amount of memory, an older version of the operating system or, in browsers that report memory, another number of CPU cores never matches (a signal only one visit has does not count as different).
   The graphics card is compared by model and chip ID, so a driver update, which changes the WebGL renderer text, is not another card. A PC that switches between its integrated and its discrete card, or falls back to software rendering, keeps its visitorId on the same IP address when it reports memory and everything outside the graphics signals (WebGL, canvas) is equal.
   From another address of the same /24, where a colleague's PC of the same model is as likely as the visitor, another number of CPU cores never matches in any browser, and at most one of these groups may have changed: fonts, screen, time zone and languages. On the same address at most two of them may. At equal scores the visitor last seen on the same IP address wins. A candidate last seen more than 30 days ago needs a score ≥ 0.90 on the same address and ≥ 0.95 on another. For Brave (named in its client hints;
   its User-Agent is Chrome's) the signals it randomises per session are left out: canvas, audio, plugins, CPU count and
   memory. A candidate from the same /24 needs a
   score ≥ 0.80; one that shares only the ASN or the JA4 needs ≥ 0.95 and the same time zone, languages, CPU core count and additional fonts (`moreFonts`), because thousands of browsers share those (see
   Accuracy), so those are looked up, through an index, among visits with the visitor's browser and canvas only (when both
   visits have a canvas, 0.95 needs both). A visit without a canvas (Safari 17+, Brave) is not looked up on other networks: it has too few signals left to tell two machines of one model apart. On every network the newest 1,000 visits sharing all heavy signals (browser, canvas, WebGL, audio, fonts, font preferences, JA4) are read first, then the newest 1,000 of the network; the best 500 are compared. A busy network therefore neither pushes a returning visitor out nor slows the lookup (see Performance). A returning visitor whose heavy signals changed is found only among those newest 1,000 visits of its network. The best score that passes its bar reuses the old ID.
   Phones and tablets (a mobile User-Agent, or a Mac or
   Linux User-Agent with a touch screen: iPadOS Safari, an Android tablet showing the desktop site) get no ASN or JA4
   candidates: every unit of a model sends the same signals, so strangers with that model on one carrier, or anywhere
   through the JA4, would merge. On IPv4 they are compared only with visits from the same address, not the whole /24; on
   IPv6, the /64 (one subscriber). This stops strangers with one model on an office or carrier /24 merging; the cost is
   that a phone without its stored ID whose address changed gets a new visitorId.
   A computer that emulates a phone in the browser's developer tools (a phone's User-Agent, but `navigator.platform` still Windows, or a Mac in Chromium) is compared
   without the signals that describe the emulated phone, so it keeps its visitorId.
   With `MATCH_LINKED_ID=1` the earlier visits of the same `linkedId` are candidates too, on any network and for phones: the score needs ≥ 0.80 (≥ 0.90 after 30
   days) and the hardware rules above still apply. An account seen on more than 10 visitors is ignored (a shared login). The browser sends `linkedId`, so such a
   match has `verified: false`. Two devices of one model on one account get one visitorId.
3. **New ID** otherwise, confidence = 1 − best score.

`verified` in the event is `false` when the visit was linked to the visitor by similarity only: a fuzzy match, or a stored
token that came from one (the token is marked, so copying someone's signals once does not become a trusted `stored` visit
later). It is `true` for a new visitor, a device ID and an unmarked token. Tokens from before this field have no mark and
count as verified. A visit with `verified: false` ties no device ID to the visitor either (`deviceKey` and `androidKey` are `null`), else the next
visit with that device ID alone would be verified. For anything that needs proof (skipping a login step, a payout) require `verified: true`.

A token proves that the visit holds the visitor's token, not that it comes from the visitor's machine: whoever copies the cookie is `stored` and verified.
`hardwareChangedAt` (Unix ms, `null`: never) tells when a verified visit last came from other hardware than the one before: another platform, amount of
memory, number of CPU cores (in browsers that report memory) or graphics card. A second graphics card of another kind (integrated, discrete) and software
rendering do not count. The visitorId stays. It is a time, not a flag of one visit, because the later visits from the new machine look normal again: ask for
the password when it is newer than the last login. More memory or a disk moved to another PC set it as well; a token copied to a machine of the same
model, or sent with copied signals or none, does not. It adds nothing to the suspect score.

Phones held upright also send `phoneScreen`: viewport width in CSS px times zoom, and the pixel ratio. FingerprintJS leaves the
screen size out on Safari 17+, and iOS Private tabs report a fake screen (an iPhone 17 Pro as 414×896) but keep the real
viewport, so this is what tells iPhone models apart. In the iOS 26.5 Simulator an iPhone 17 Pro Max, 17 Pro and 17e got three
visitor IDs, and each kept its ID between a Private and a normal tab. Landscape phones and tablets send nothing.

Computers also send `moreFonts`: which of 122 fonts are installed that FingerprintJS does not check (it checks 50). They come with
Office, Adobe, Windows versions, developer tools, Vietnamese software and Linux. On one PC the list was the same in two profiles
and in private windows of Edge (17 fonts), Brave (13), Firefox (17) and WebKit (16), took about 50 ms in Chromium and 18 ms in
Firefox and WebKit, and did not pick up web fonts of the page. How often it tells two PCs of one model apart is not measured:
there was only one PC.

## Accuracy

`bench/fpstalker.mjs` replays the [FP-Stalker](https://github.com/Spirals-Team/FPStalker) dataset: 14,998 real fingerprints of
1,819 browsers from the AmIUnique extension (2015-10 to 2017), each tagged with its browser. Each fingerprint visits every 3 days
of its lifetime (24,940 visits) with the cookie and storage wiped first, so only the fuzzy match can recognise the browser, as
in an incognito window or after clearing site data. Shares of the 22,667 visits by a browser seen in the previous 30 days:

| Candidates and bars | Same visitorId | Another browser's | New visitorId | First visits merged | visitorIds per browser |
| --- | --- | --- | --- | --- | --- |
| Same /24 only (no JA4), 0.80 | 72.7% | 1.5% | 25.8% | 2.8% | 4.42 |
| Same /24, ASN or JA4, all at 0.80 | 77.6% | 10.0% | 12.3% | 14.2% | 2.77 |
| **Same /24 at 0.80, ASN or JA4 only at 0.95 (default)** | **82.0%** | **1.8%** | 16.3% | 3.7% | 3.22 |
| Same /24 at 0.80, ASN or JA4 only at 0.90 | 81.8% | 4.5% | 13.7% | 6.5% | 2.92 |
| Same /24 at 0.85, ASN or JA4 only at 0.95 | 80.8% | 1.7% | 17.4% | 3.6% | 3.37 |
| Same /24 at 0.75, ASN or JA4 only at 0.95 | 83.0% | 2.0% | 15.0% | 4.1% | 3.06 |

Candidates from other networks are looked up by browser and canvas in every row, as the server does.
"First visits merged" is the share of 2,273 first visits (or returns after 30+ days) given an existing browser's ID. For
comparison, a hash of all signals (the visitorId of open-source FingerprintJS) stays the same for 51.8% of returning visits and
merges 2.2% of first visits. A proxy, not production accuracy: 2016 signals (Flash fonts, no audio; 75% of rows lack WebGL),
the timezone as a UTC offset, IPs hashed one per address, so a /24 holds only the browsers behind one address (behind a
carrier-grade NAT it holds far more, which is why the same-network bar is not 0.75), no memory, CPU core count, OS version or additional fonts (so the table does not measure the rules on those, nor the one on two graphics cards), no
ASN, and the browser family in place of the JA4 (every user of a browser is a candidate), and few phones (38 of the 1,819
browsers; phones match only on their own address on IPv4, their /64 on IPv6). A browser that keeps its storage keeps its ID;
the table is the worst case.

The 0.95 bar costs returning visitors on a new network: on the Edge test fixture a trip abroad (timezone, language and locale
changed) scores 0.92 and a private window hiding fonts 0.93, so on another network without the stored ID they get a new
visitorId; on the same /24 they still match. Live browsers (end-to-end tests, one PC): Edge, Firefox and WebKit each
re-identified themselves after a timezone/locale/window change (0.88-0.93) and in private windows, and were never merged with
each other. Six Chrome versions on that PC (151 to 161, automated, one JA4 family): updates changed only the audio (151 to 153) and canvas (157 to 159) signals; the worst pair, 151 against 159, scores 0.84, which the 0.80 bar accepts on the same /24.

`test/cases.test.js` states for 134 situations whether a visitor without its stored ID is recognised: updates of the browser, the
system and the graphics driver, a second graphics card, monitors, trips, VPNs, installed fonts, private windows, phones, long
breaks, and other machines of the same model. Of these, 77 returning visitors keep their visitorId and 39 strangers get their own; the other 18
are listed as known limits: 14 returning visitors that get a new visitorId (such as a browser update on another network, a memory upgrade, or a
phone that moved from Wi-Fi to mobile data) and 4 pairs of strangers that share one (such as two phones of one model behind one
address). They stay because joining the first kind would join strangers with a machine of the same model, and because the second kind sends the same signals.
With `MATCH_LINKED_ID=1` and a signed-in account 12 of the 14 keep their visitorId; the other two are changed hardware (more memory, a second graphics card
together with a monitor).

Live traffic was not measured (there was none). Once a server has visits, `node bench/live.mjs visitorprint.db` (or a
`postgres://` URL; `--days`, `--threshold` and `--wide` try other settings) measures it: it replays the stored visits whose visitor is known for certain, because
they came with a trusted stored ID or began a new visitor, as if none had a stored ID, and reports for computers and phones how
often each got the same visitorId, another visitor's or a new one, and which signals had changed on the visits not recognised. It only reads the
database. A visitor who had cleared the stored ID counts as two, so the share of wrong matches it gives is an upper limit.
A second way: send the signed-in account as `linkedId` and count visitorIds
per account (missed matches raise it, and so do people's other devices) and accounts per visitorId (wrong merges raise it, and
so do shared devices). Fingerprint Pro on the same pages with the same `linkedId` gives its two numbers for the same people and
devices, so the gap between the two is down to identification. On SQLite (on Postgres write `data::jsonb->>'linkedId'`):

```sql
SELECT AVG(n) FROM (SELECT COUNT(DISTINCT visitor_id) n FROM events WHERE json_extract(data, '$.linkedId') IS NOT NULL GROUP BY json_extract(data, '$.linkedId')) t;
SELECT AVG(n) FROM (SELECT COUNT(DISTINCT json_extract(data, '$.linkedId')) n FROM events WHERE json_extract(data, '$.linkedId') IS NOT NULL GROUP BY visitor_id) t;
```

Against the client-only hashes, on the same PC (Edge 159, Brave 1.101, Firefox 159, WebKit; a fresh context each time, so
no stored ID): FingerprintJS's own hash changed with the timezone and locale in every browser, with the window size in
Edge, Brave and WebKit, in Firefox private windows, and in Brave on every new session; [ThumbmarkJS](https://github.com/thumbmarkjs/thumbmarkjs)
1.13.1 (MIT) changed with the timezone and locale and in Firefox private windows. visitorprint kept one visitorId in all of
these, and all three told the four browsers apart. ThumbmarkJS's open-source hash stays the same more often because it
leaves out what browsers randomise; Brave's list here comes from the same measurement. It is not used: its hash is all
or nothing (no score), and by default it sends a sample of runs to its vendor and loads a script from it.

## Network signals

- **JA4** follows the FoxIO spec; GREASE inside signature_algorithms is ignored as in upstream fix d66336ef (checked against
  FoxIO's `sigalg-grease` capture). On live Firefox 159 and WebKit ClientHellos it equals fingerproxy 1.2.3's value. On Edge it
  differs: fingerproxy keeps the GREASE sigalg, so its JA4 changes from connection to connection. Matching uses only the part
  a browser keeps across connections (`ja4Stable`: version, SNI flag, cipher count and hash, ALPN), because session resumption
  adds extensions; that part is the same either way. Cloudflare has the JA4 only on the Enterprise plan with Bot Management
  (`cf.bot_management.ja4`, sent as `cf-ja4` by the managed transform "Add bot protection headers"; from its docs). Tried
  through a free quick tunnel: no `cf-ja4` arrives; `X-Forwarded-For` ends with the real client address, which
  `TRUST_PROXY=1` takes (a forged one stays on the left); a forged `cf-connecting-ip` is refused (error 1000); but forged
  `cf-ja4`, `x-ja4`, `true-client-ip` and `cf-bot-score` reach the server unchanged. The docs do not say whether the managed
  transform replaces a `cf-ja4` the client sent: check that before `JA4_HEADER=cf-ja4`, or use a Worker that sets a header of
  its own from `request.cf.botManagement.ja4` on every request. Either way let only Cloudflare's addresses reach the server.
  Without Enterprise the JA4 needs the TLS handshake to reach this server: a DNS-only record with `TLS_KEY`/`TLS_CERT`, or
  fingerproxy in front (both covered by the end-to-end tests).
- **HTTP/2** (fingerproxy, Akamai format): SETTINGS, WINDOW_UPDATE and pseudo-header order are a signal; PRIORITY is dropped
  because it grows with every stream. Pseudo-header order differs per engine (Edge `m,a,s,p`, Firefox `m,p,a,s`, WebKit `m,s,a,p`).
- **Header order** is recorded only without a proxy (a Go proxy rewrites it).
- **JA4H / JA4T** (`JA4PLUS=1`, off by default). JA4H hashes the request: method, HTTP version, header names in order,
  whether Cookie and Referer are sent, the first Accept-Language, cookie names and values. JA4T is the client's SYN: TCP
  window, options, MSS and window scale. Both belong to FoxIO's JA4+, which is not BSD like JA4 but under the
  [FoxIO License 1.1](https://github.com/FoxIO-LLC/ja4/blob/main/LICENSE): use for your own non-commercial or internal
  purposes only; using them to give value to paying customers, even without showing them the fingerprints, needs an OEM
  licence from FoxIO, and the methods are patent pending. `src/ja4plus.js` carries that notice: keep it with every copy.
  Written from FoxIO's spec; equal to the values in its Wireshark plugin's test data for 20 requests and 2 SYNs (IPv4 and
  IPv6). JA4T reads the SYN Linux keeps for each connection (`TCP_SAVED_SYN`, through Node 26's experimental `node:ffi`,
  which prints a warning on start); on other systems it is `null`. Neither is taken behind a proxy (the proxy's own
  headers and SYN arrive), and neither is used for matching: JA4H changes with the cookie and Referer, and header order and
  p0f cover the rest. Edge 159's identify request is `po11nr…` on a first visit and `po11cr…` once it has the cookie.
- **ASN / VPN**: `vpn.methods.timezoneMismatch` is set when the browser clock fits no timezone of the IP's country.
  `publicVPN` comes from the paid GeoIP2 Anonymous-IP database or, free, from `IP_LISTS`:
  [Tor bulk exit list](https://check.torproject.org/torbulkexitlist) (`tor_exit_node`),
  [X4BNet lists_vpn](https://github.com/X4BNet/lists_vpn) `output/vpn/ipv4.txt` (`anonymous_vpn`) and
  `output/datacenter/ipv4.txt` (`hosting_provider`), and Apple's
  [Private Relay egress ranges](https://mask-api.icloud.com/egress-ip-ranges.csv) (`relay`). X4BNet's README puts its
  scripts and lists under MIT (there is no LICENSE file); the lists are built from IPLocate's IP-to-ASN data (CC BY-SA 4.0),
  so credit IPLocate.io as well. Its VPN list also holds every Private Relay range, so a relay address is
  reported as `vpn.methods.relay`, not `publicVPN` (Private Relay hides the IP but keeps the region). Measured 2026-12-19:
  the four lists (344k entries) load in 0.65 s and take 163 MB; a lookup takes microseconds; they flag 6,761 of NordVPN's 6,824
  server IPs (99.1%, from NordVPN's public server API) and all 576 Mullvad servers, and none of the VNPT and Viettel
  addresses tried. Refresh the files daily (Tor exits change within hours) and restart the server.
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
  and WebKit private sessions do (verified on Firefox 159 and Playwright WebKit, and by hand on Safari 26.6.2 in a macOS 26.7
  VM, on iOS 26.5 Safari in the iOS Simulator and on a physical iPhone with iOS 27.3: normal `false`, Private `true` with the
  same visitor ID). Chromium incognito and Edge InPrivate allow it and show no difference in storage quota either; what
  differs is that they block third-party cookies, so a frame from another site gets no storage access.
  With `frame` set, the agent asks that frame (Chromium only, not Brave, which blocks them by default): no access = `true`;
  no answer within 3 s of `load()` = `null` (`get()` waits for the rest of those 3 s at most). A frame from another site needs
  a new renderer process: with eight Edge windows opening at once it answered up to 2 s after the page started, and the
  earlier one-second wait gave `null` in 2 of 24 such runs; 3 s gave none in 72 (32 of them with every CPU core busy).
  A user who blocks third-party cookies in a normal window also gets `true`. Without `frame`, Chromium browsers get `null`.
  Measured on Edge 159 InPrivate (end-to-end test) and Chromium 147 incognito, and over the Internet: the server behind one
  Cloudflare quick tunnel (`*.trycloudflare.com`) with `frame.html` from a second one, Edge normal `false`, InPrivate `true`,
  same visitor ID, and the same on a Redmi Note 8 Pro (Android 11, Chrome 159) with an Incognito tab. The phone's first visit
  got `null`: the frame came from a host the phone had not loaded before, and in a timed probe the first two loads from a new
  tunnel name took over 8 s and 2.1 s, the third 0.5 s (0.6 s from a host it had loaded before). `frame.html` is a static
  file, so any free static host on another registrable domain works for it (a name under a
  [Public Suffix List](https://publicsuffix.org/) entry such as `github.io` or `pages.dev` counts as its own site). Firefox
  private windows still grant the frame access and WebKit never does, so neither is asked.

## Smart signals

Every event carries Fingerprint's Smart Signals in their v3 shapes, `null` when the server cannot tell (no WebGL, an agent
without checks, no IP list for it):

| Field | Set from |
| --- | --- |
| `velocity` | counts over the last 5 minutes, hour and 24 hours, this event included: the visitor's `events`, `distinctIp`, `distinctCountry` and `distinctLinkedId`, the IP's `ipEvents`, the linkedId's `distinctIpByLinkedId` and `distinctVisitorIdByLinkedId`. Each `{ intervals: { 5m, 1h, 24h } }`, or `{}` with nothing to count (no linkedId, no country database) |
| `highActivity` | `{ result, dailyRequests }`: more than `HIGH_ACTIVITY` events of the visitor in 24 hours |
| `virtualMachine` | the WebGL renderer is a software or virtual GPU: SwiftShader (Chromium without a GPU), llvmpipe, softpipe, virgl, VMware, VirtualBox, Parallels, QEMU, Hyper-V, Microsoft Basic Render Driver |
| `developerTools` | a `console.table` of 200 rows takes 1 ms or more, so something renders the console |
| `privacySettings` | a two-colour canvas reads back with other pixels: canvas randomisation |
| `antiDetectBrowser` | `{ result, apis }`: browser APIs a script replaced (canvas, WebGL, audio, `navigator`, `screen`, timezone, `Function.prototype.toString`). A native function prints `[native code]` under its own name, has no `prototype`, sits on the prototype and not the object, and a native getter refuses an object that is not a real instance |
| `tor`, `proxy` | the IP is on the `tor_exit_node` list; on `public_proxy` (`details.proxyType: data_center`) or `residential_proxy` (`residential`) |
| `ipBlocklist` | `{ result, details: { emailSpam, attackSource } }` from the `email_spam` and `attack_source` lists |
| `behavior` | not one of Fingerprint's: mouse, touch and keyboard input on the page between `load()` and `get()`, as counts `{ moves, clicks, keys, touches, synthetic }` (never which key or where). `synthetic` counts input events a page script dispatched itself, as form-filling scripts do. Adds nothing to the suspect score |
| `suspectScore` | `{ result }`: the sum of Fingerprint's published web weights for the signals that fired: virtual machine, Tor, data-center proxy and email spam 14, attack source 13, tampering, anti-detect browser and developer tools 8, bot 7, privacy settings, residential proxy and high activity 6, incognito, public VPN and relay 4, timezone mismatch 3 (velocity and the OS-mismatch VPN method do not count, as in Fingerprint) |

The agent sends its checks next to the components, not in them, so they never change the visitor's signals. Measured on
one PC through the agent and server: Edge 159 with `--disable-gpu` renders WebGL with SwiftShader (`virtualMachine: true`),
with its GPU `false`. A `console.table` took 0 ms in Edge 159 and Firefox 159 and 2-5 ms with DevTools open, and also under
Playwright on Edge and WebKit, which listen to the console (Playwright's Firefox does not). The canvas came back changed in
Brave 1.101 (165 of 256 pixels) and Firefox with `resistFingerprinting` (all of them), unchanged in Edge, Firefox and WebKit,
private windows included. Every checked API was native in Edge, Brave, Firefox and WebKit; the end-to-end test's spoofing
script was caught on all five APIs it replaces, and so were the same overrides wrapped in a `Proxy`, one set on `navigator`
itself, and a stealth-plugin getter behind a patched `Function.prototype.toString`. Velocity is counted through the visitor, IP and linkedId indexes, over at most 10,000 earlier events per key (past that the 24-hour count is left
out; Fingerprint leaves it out past 20,000).

## Performance

A visit with the token of a known visitor needs no lookup and waits for no other visit; other visits from one /24 (IPv6 /64) are identified one at a time. Lookups read a bounded number of rows from covering indexes. A returning visitor without a token whose signals equal one of the 20 newest visits with the same heavy signals on its network is found by that small lookup alone. The signals of the last 5,000 compared events stay in memory per process. A visit whose IP address, ASN, JA4 and signals equal those of the visitor's last indexed visit, at most a day earlier, is saved in full but not added to the indexes for matching: the earlier visit already stands for it. On SQLite, visits arriving together share one commit and are answered after it. On Postgres, visits with a token arriving together share statements, up to 64 in one. Expired events are deleted 50 at a time so that a purge does not hold up visits.

Measured on one PC (Node 26), before and after the changes that brought this, both in the same session, because the speed of the PC changed by up to a half between sessions. Ranges are the lowest and highest of the rounds.

One `identify` call among 250,000 events (last row: 300,000), median (highest 99th percentile) in ms, SQLite; median only on Postgres:

| Visit | SQLite before | SQLite after | Postgres before | Postgres after |
| --- | --- | --- | --- | --- |
| New PC on a /24 with 100,000 events | 560 (770) | 4.2 (12) | 305-313 | 7.5-7.8 |
| New phone on a carrier address with 50,000 events | 250 (450) | 4.2 (12) | 167-169 | 7.5-7.7 |
| Known machine model on a new network, no token | 280 (510) | 3.0 (4.9) | 509-524 | 7.1-7.2 |
| Returning visitor with its token | 3.0-3.2 (8.7) | 1.9-3.5 (11) | 5.3-5.6 | 4.5-4.6 |

Visits per second over HTTP from 256 connections among 300,000 events, and, last row, 64 calls of `identify` at a time without HTTP, always one server process, three rounds:

| Visits | SQLite before | SQLite after | Postgres before | Postgres after |
| --- | --- | --- | --- | --- |
| Returning with the token | 350-400 | 2,760-3,010 | 1,190-1,510 | 9,260-9,480 |
| Returning without the token | 340-360 | 2,710-2,760 | 1,140-1,230 | 1,250-1,320 |
| New | 330-340 | 1,430-1,530 | 990-1,080 | 1,160-1,220 |
| Same machine, new browser profile | 320-360 | 2,320-2,420 | 1,240-1,380 | 1,230-1,340 |
| With the token, all from one /24 | not measured | not measured | 206-214 | 4,470-4,480 |

The large gains are in crowded networks: 22 to 130 times for one call. Elsewhere one process answers 4.2 to 8.6 times as many visits on SQLite. Before, each visit was its own commit there, so that number depends on the disk: in other sessions the old code reached 600 to 770, which makes it 2.4 to 5 times. On Postgres it is 6 to 8 times as many visits with a token; the others gain at most a quarter, and those of the same machine nothing. The HTTP rows also include the smaller request body. A Node server that only parses the request and answers reached about 15,000 per second with the old 38 KB body and 35,000 with the 6 KB one on this PC, so that is the limit of one process.

Under this load SQLite stops for 0.2 to 0.7 s at some commits (1.8 s once, at the start), when it copies the -wal file into the database; every visit waits meanwhile. Checkpoints in a second thread did not remove it.

Several processes need Postgres; SQLite is for one. This PC also ran Postgres and the clients:

| Visits, four processes on Postgres | before | after |
| --- | --- | --- |
| Returning with the token | 3,150-3,340 | 5,240-5,970 |
| Returning without the token | 2,860-2,950 | 3,030-3,130 |
| New | 1,520-1,570 | 1,370-1,550 |
| Same machine, new browser profile | 1,540-1,560 | 1,480-1,600 |

After loading many events into Postgres at once (a restored backup, an import), run `ANALYZE events`: until Postgres has statistics of the table, looking up a known machine model on a new network took 410 ms instead of 7. Postgres collects them by itself some time later.

## Tests

`npm test` runs unit and server tests (the network tests use the test databases published in
[maxmind/MaxMind-DB](https://github.com/maxmind/MaxMind-DB), Apache-2.0 or MIT, copied to `test/fixtures`, and a fake p0f).
With `GEO_DB=asn.mmdb,country.mmdb` it also checks real databases (passes with DB-IP Lite 2026-12). They also cover retention (returning after purge, changing the secret, deleted data gone from SQLite files), the
Server API search, update and delete with Fingerprint's error messages, the rate limit, compressed scripts and their 304s, velocity over its three windows and
the 10,000-event cap, the suspect score, a table from an older version gaining the new columns, and apps: a reinstalled app
found by its device ID, a second app signed with the same key found by the Android ID and one signed with another key kept
apart, two units of one model with every signal equal kept apart, and unusable IDs (empty, too short, an all-zero UUID)
ignored.
`test/e2e.test.js` drives real Microsoft Edge through `playwright-core` over HTTPS: same profile, cookie cleared (restored from
localStorage), cookie and localStorage cleared (restored from IndexedDB), fresh context with a different timezone, locale and
window size (fuzzy match), a context with spoofed canvas/WebGL/audio/CPU (new visitor, anti-detect browser), a stealth-plugin
override behind a patched `toString` (anti-detect browser), Edge without a GPU (virtual machine), an InPrivate window (incognito with a
frame on 127.0.0.1, same visitor), a non-automated browser (not flagged as a bot) and phones (mobile emulation) that differ
only in screen width (two models, two visitor IDs), and two units of one phone model on two networks of one carrier
(two visitor IDs; a desktop browser on those networks is matched), JA4H of the agent's request, and mouse and keyboard input
(counted as a person's) next to events a page script dispatched (counted as `synthetic`). It is skipped when Edge is not installed. `test/proxy.e2e.test.js` puts the real fingerproxy binary in front
(`FINGERPROXY_BIN=/path/to/fingerproxy`) and checks JA4, HTTP/2 and incognito with Edge, Firefox (normal and private) and WebKit
(on-disk profile and private session) and Brave (`BRAVE_BIN`; two profiles and a private window, passes with Brave 1.101), that
each private window keeps its browser's visitor ID and that engines are never merged; browsers that are not installed are
skipped. `test/p0f.e2e.test.js` asks a real p0f (`P0F_SOCKET`, Linux; passes in
WSL with p0f 3.09b started as root with `p0f -i any -s /run/p0f.sock`, run by a Linux build of Node).
`test/ja4plus.test.js` checks JA4H and JA4T against FoxIO's test data and the fields the server records; on Linux also
the SYN of a real connection (passes in WSL with the Linux build of Node 26).
`test/pg.test.js` needs a Postgres server (`TEST_DATABASE_URL=postgres://...`; passes on PostgreSQL 18.7) and works in a
throw-away schema: the Postgres store returns the same candidates, visits, events, velocity counts and search pages as SQLite
for 200 events and 1,280 candidate queries, four processes starting together create the table once (without the advisory lock
45 of 60 such starts failed), three opening a table from an older version add its new columns once, two
servers on one database recognise each other's visitor, and simultaneous first visits handled by two processes get one
visitorId. Measured with two real server processes on one database, 40 pairs of simultaneous first visits from one /24, one
to each process: 40 pairs got two visitorIds before the per-prefix lock, none with it. Visits with the token of a known visitor do not take the lock.
`test/live.test.js` checks the replay of stored visits. `test/bench.test.js` checks the benchmark's dump parser and replay on made-up rows. The benchmark itself needs the data:
download `extension1.txt.tar.gz` and `extension2.txt.tar.gz` from the FP-Stalker repository (AGPL-3.0; the data is not copied
here), extract them and run `node bench/fpstalker.mjs extension1.txt extension2.txt [--threshold 0.8] [--wide 0.95]`
(about 15 seconds on one PC).
`test/client.test.js` checks the npm package through its names (`visitorprint`, `visitorprint/server`, `visitorprint/agent`): the server
mounted under a path of a backend's own server, every client call against it with the errors it gets, sealed results with key
rotation and the webhook's signature. Not part of `npm test`, the package was also installed from `npm pack` into an empty
project: `npx visitorprint` served and identified, a strict TypeScript project type-checked against the shipped types, and esbuild
and Vite bundled the agent leaving its two imports from the server alone.
`.github/workflows/ci.yml` runs all but the browser, fingerproxy and p0f tests on Linux with Postgres 18 on every push to `main` and every pull request, builds the
image, waits for its container to be healthy and stops it. It also builds the Android library and publishes it as above; Android lint
fails that build on a call newer than API 21. Nothing is run on a phone there. Run `npm test` on a PC with Edge before a release: a CI machine has no GPU.
`sdk/check` holds the checks of the app libraries, run by hand: `Probe.java` with `AndroidManifest.xml` as an app built with
Gradle 9.9 and the Android Gradle plugin 9.5 that takes the library from Maven, or on an Android phone in Termux (or run
there outside an app, with a made-up Android ID), and `Probe.swift` as an app that takes the Swift package as a dependency
(built with xtool and run on an iPhone) or in the iOS Simulator. How to build and run each is at the top of the file.

## Not covered (compared with Fingerprint Pro)

- No machine-learned matching: weights and thresholds are hand-set, checked on the tests and the offline replay above.
  Accuracy on live traffic is not measured (`bench/live.mjs` does it once a server has visits, see the end of Accuracy).
- Devices of one model look alike: phones of the same screen width (an iPhone 16 Pro and an iPhone 17 Pro are both 402 px
  wide) and iOS version behind one IPv4 address (or IPv6 /64) merge when they have no stored ID (on other networks
  they are kept apart, at the cost
  that a phone without its stored ID on a new network gets a new visitorId). Safari, Firefox and Brave randomise or reduce
  several signals; FingerprintJS skips canvas and audio on Safari 17+, and Brave's randomised signals are left out, so
  Safari and Brave visitors are told apart by fewer signals (a Safari Private window had every signal equal to the normal
  window). Brave was tried on Windows only; other Brave versions may randomise more.
- Two physical phones were tried, over the Internet through Cloudflare: an iPhone 16 Pro Max with iOS 27.3 Safari (a new
  visitor, `stored` on reload, the same visitorId in a Private tab by fuzzy match with score 1) and a Redmi Note 8 Pro with
  Android 11 (Chrome 159: a new visitor, the same visitorId by fuzzy match with score 1 on another site with no stored ID,
  `stored` back on the first site, the same visitorId in an Incognito tab; Mi Browser on the same phone got its own
  visitorId). With one phone of each model, two physical phones of one model were not compared. Two iPhone 17 Pro
  Simulators (iOS 26.5 Safari, one Mac) sent the same 37 signals (score 1); visiting from two /24s of one ASN they got two
  visitorIds. Each physical phone also stood in for a second unit of itself. That is the hardest case: two units of a model
  are at most as alike as one unit with itself, and phones get no ASN or JA4 candidates whatever their score. With the
  server playing two /24s of one ASN, the Redmi in an Incognito tab and the iPhone without its stored ID sent the same
  signals on the other /24 (40 and 37, score 1) and got a new visitorId, where the ASN candidates alone would have merged
  them; the Redmi got its first visitorId back on its own /24 by fuzzy match, and the iPhone's signals scored 0 against the
  Redmi's on one /24. The end-to-end test does the same with two emulated phones in Edge. These measurements were made
  when phones were still matched on the whole /24.
- Incognito on Chromium needs `frame.html` on a second registrable domain and cannot be told apart from blocked third-party
  cookies.
- The free VPN lists catch commercial VPN servers, hosting ranges and Tor exits, not residential proxies or a VPN on a home
  line. The paid GeoIP2 Anonymous-IP database was tried only with MaxMind's test file.
- Fewer signals than the 100+ Fingerprint Pro states: on Edge 159 the agent sends 42 FingerprintJS components, 23 BotD
  checks, the additional fonts and, on phones, the phone screen; the server adds JA4, HTTP/2, header order, IP, ASN, country, IP lists and p0f.
- The app libraries (see Apps) send the device ID and the token, none of the other device signals Fingerprint's SDKs
  collect. Nothing is published to npm, Maven Central or a Swift package index: install from this repository (npm and
  Swift package from its URL or path, the Android library through a Maven repository you publish it to). The Android one ran on
  one phone in an app installed with adb, not from Google Play; the iOS one on one iPhone (ad hoc install) and in the
  Simulator, not installed from the App Store.
- Smart signals are rules, not Fingerprint's trained models: anti-detect browsers patched in their engine replace no API in
  JavaScript and pass; a VM with GPU passthrough shows a real GPU and passes; `developerTools` is also `true` under automation
  (Playwright on Chromium and WebKit); `highActivity` uses a fixed threshold, not the customer's busiest 2%. No list ships for
  `email_spam`, `attack_source`, `public_proxy` or `residential_proxy`, and none was tried: bring your own.
- Search returns at most 100 events per page and filters in the server everything but visitor, linkedId and time, reading at
  most 5,000 events per call, so a rare filter can return a short page with a `paginationKey` to go on. `bot=good` finds
  nothing (there is no list of good bots).
- The rate limit is in memory with a fixed one-minute window, per server process: behind several processes each allows the
  limit. Visitors behind one NAT share it.
- Signals come from the browser and can be forged: someone who copies a visitor's real signals on the same /24 (for a
  phone, the same IPv4 address) gets its visitorId. Such a visit has `verified: false`, also later with its token; act only
  on `verified: true` where identity matters, and act on `requestId` once, checking the event's `timestamp`, in the
  backend.
- A database from an older version fills visitors and devices from its events when it first opens. The first start also builds the new indexes: 7 s for a SQLite file of 300,000 events, during which the server does not answer. On Postgres it holds up writes to the table until it is done, so upgrade in a quiet hour. Its older events lack the new lookup columns, so they are candidates only on their own /24, and count in velocity and search only by visitor and time, until they age out. Events older than the `ip` column are no candidates for phones on IPv4.
- JA4H and JA4T are off by default for their licence (see Network signals) and JA4T needs Linux. JA4S is not computed: it
  fingerprints a server's reply, which here is always this server's own.
- Mouse and keyboard input is only counted (`behavior`), not scored: bot-management vendors (Akamai, DataDome, HUMAN) train
  models on movement paths and key timing across many sites. Automation driving a real browser (Playwright, Selenium,
  CDP) sends trusted input and is counted as a person (checked with Playwright on Edge 159); only a page script's own
  events count as `synthetic`. A page that calls `get()` straight after `load()` gets zeros.
- Browser releases change signals: rerun the end-to-end tests and watch the share of `new` visitors after each one.
- Visits without the token of a known visitor are identified one at a time per /24 (on Postgres across all server processes), so that two first visits of a browser arriving together (two tabs) get one visitorId. New visitors behind one carrier-grade NAT therefore queue; those who come back with their token do not.

## Legal

Fingerprinting is personal-data processing under GDPR and Vietnamese personal-data protection law: state the purpose (fraud prevention),
get consent where required, set a retention period (`RETENTION_DAYS`) and let users ask for deletion (`DELETE /visitors/<visitorId>`).

- Vietnam’s Law 91/2025/QH15 on personal data protection is in force since 1 January 2026 ([law text](https://static3.luatvietnam.vn/uploaded/vietlawfile/2025/7/91_2025_qh15_incom_110725173542.pdf)).
- Hashes and HMACs here remain personal data: they single out a browser, and Article 12 says encrypted personal data stays personal data.
- Article 19 allows necessary processing to protect legitimate interests against infringement, but the operator must prove that case. Ask a lawyer whether this fraud prevention qualifies.
- Article 14 requires deletion that prevents restoration. SQLite files are covered above; on Postgres, deleted rows stay in files until `VACUUM` reuses the space. Database backups and webhook receivers keep their own copies; delete there too.

Not legal advice.

## License

[MIT](LICENSE), except `src/ja4plus.js` (JA4H and JA4T, off by default): FoxIO License 1.1, non-commercial use only. To use visitorprint in a paid
product, leave `JA4PLUS` unset or get a licence from FoxIO. The npm packages it installs are MIT or ISC. Some test data comes from others; [NOTICE](NOTICE) lists it.
