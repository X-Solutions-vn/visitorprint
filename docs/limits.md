# Not covered (compared with Fingerprint Pro)

Part of the [visitorprint documentation](../README.md).

- No machine-learned matching: weights and thresholds are hand-set, checked on the tests and the offline replay (see [Accuracy](matching.md#accuracy)).
  Accuracy on live traffic is not measured (`bench/live.mjs` does it once a server has visits, see the end of [Accuracy](matching.md#accuracy)).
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
- The app libraries (see [Apps](../README.md#apps)) send the device ID and the token, none of the other device signals Fingerprint's SDKs
  collect. Nothing is published to npm, Maven Central or a Swift package index: install from this repository (npm and
  Swift package from its URL or path, the Android library as a file of the release or through a Maven repository you publish it to). The Android one ran on
  one phone in an app installed with adb, not from Google Play; the iOS one on one iPhone (ad hoc install) and in the
  Simulator, not installed from the App Store.
- Smart signals are rules, not Fingerprint's trained models: anti-detect browsers patched in their engine replace no API in
  JavaScript and pass; a VM with GPU passthrough shows a real GPU and passes; `developerTools` is also `true` under automation
  (Playwright on Chromium and WebKit); `highActivity` uses a fixed threshold, not the customer's busiest 2%. No list ships for
  `email_spam`, `attack_source`, `public_proxy` or `residential_proxy`, and none was tried: bring your own.
- Search returns at most 100 events per page and filters in the server everything but visitor, linkedId and time, reading at
  most 5,000 events per call, so a rare filter can return a short page with a `paginationKey` to go on. `bot=good` finds
  nothing (there is no list of good bots).
- The rate limits are in memory with fixed windows of a minute and a day, per server process: behind several processes each allows the
  limits, and a restart starts the day again. Visitors behind one NAT share them. They hold back one address, not a flood from many: watch the free disk space.
- Signals come from the browser and can be forged: someone who copies a visitor's real signals on the same /24 (for a
  phone, the same IPv4 address) gets its visitorId. Such a visit has `verified: false`, also later with its token; act only
  on `verified: true` where identity matters, and act on `requestId` once, checking the event's `timestamp`, in the
  backend.
- A database from an older version fills visitors and devices from its events when it first opens. The first start also builds the new indexes: 7 s for a SQLite file of 300,000 events, during which the server does not answer. On Postgres it holds up writes to the table until it is done, so upgrade in a quiet hour. Its older events lack the new lookup columns, so they are candidates only on their own /24, and count in velocity and search only by visitor and time, until they age out. Events older than the `ip` column are no candidates for phones on IPv4.
- JA4H and JA4T are off by default for their licence (see [Network signals](signals.md#network-signals)) and JA4T needs Linux. JA4S is not computed: it
  fingerprints a server's reply, which here is always this server's own.
- Mouse and keyboard input is only counted (`behavior`), not scored: bot-management vendors (Akamai, DataDome, HUMAN) train
  models on movement paths and key timing across many sites. Automation driving a real browser (Playwright, Selenium,
  CDP) sends trusted input and is counted as a person (checked with Playwright on Edge 159); only a page script's own
  events count as `synthetic`. A page that calls `get()` straight after `load()` gets zeros.
- Browser releases change signals: rerun the end-to-end tests and watch the share of `new` visitors after each one.
- Visits without the token of a known visitor are identified one at a time per /24 (on Postgres across all server processes), so that two first visits of a browser arriving together (two tabs) get one visitorId. New visitors behind one carrier-grade NAT therefore queue; those who come back with their token do not. The second tab also waits up to 3 s for the first one's token, so that it is not known by similarity only (`verified: false`); where the browser has no Web Locks (a page over plain HTTP) it does not wait.
