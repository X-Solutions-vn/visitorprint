# Tests

Part of the [visitorprint documentation](../README.md).

`npm test` runs unit and server tests (the network tests use the test databases published in
[maxmind/MaxMind-DB](https://github.com/maxmind/MaxMind-DB), Apache-2.0 or MIT, copied to `test/fixtures`, and a fake p0f).
With `GEO_DB=asn.mmdb,country.mmdb` it also checks real databases (passes with DB-IP Lite 2026-12). They also cover retention (returning after purge, changing the secret, deleted data gone from SQLite files), the
Server API search, update and delete with Fingerprint's error messages, the rate limit, compressed scripts and their 304s, velocity over its three windows and
the 10,000-event cap, the suspect score, a table from an older version gaining the new columns, and apps: a reinstalled app
found by its device ID, a second app signed with the same key found by the Android ID and one signed with another key kept
apart, two units of one model with every signal equal kept apart, and unusable IDs (empty, too short, an all-zero UUID)
ignored.
`test/e2e.test.js` drives real Microsoft Edge through `playwright-core` over HTTPS: same profile, cookie cleared (restored from
localStorage), cookie and localStorage cleared (restored from IndexedDB), two tabs opened together at a first visit (both verified), fresh context with a different timezone, locale and
window size (fuzzy match), a context with spoofed canvas/WebGL/audio/CPU (new visitor, anti-detect browser), a stealth-plugin
override behind a patched `toString` (anti-detect browser), Edge without a GPU (virtual machine), an InPrivate window (incognito with a
frame on 127.0.0.1, same visitor), an incognito answer that comes after the agent's 3 s wait (sent by the next `get()`), a non-automated browser (not flagged as a bot) and phones (mobile emulation) that differ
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
servers on one database recognise each other's visitor, a visit under way while its visitor is deleted does not bring it back, the events of a visitor are deleted 500 at a time past those another statement holds, and simultaneous first visits handled by two processes get one
visitorId. Measured with two real server processes on one database, 40 pairs of simultaneous first visits from one /24, one
to each process: 40 pairs got two visitorIds before the per-prefix lock, none with it. Visits with the token of a known visitor do not take the lock.
`test/live.test.js` checks the replay of stored visits. `test/bench.test.js` checks the benchmark's dump parser and replay on made-up rows. The benchmark itself needs the data:
download `extension1.txt.tar.gz` and `extension2.txt.tar.gz` from the FP-Stalker repository (AGPL-3.0; the data is not copied
here), extract them and run `node bench/fpstalker.mjs extension1.txt extension2.txt [--threshold 0.8] [--wide 0.95]`
(about 15 seconds on one PC).
Four more scripts in `bench` need no data. `node bench/matrix.mjs` identifies 16,536 made-up cases (10 devices, 18 changes alone and in pairs, 4 networks,
3 absences, and second machines) and counts returning visitors that keep their visitorId and strangers that get their own; `--failed` lists the others.
`node bench/site.mjs` simulates a site of 3,300 machines for 60 days and shows how many get another machine's visitorId at home, in an office, in a
computer room and on mobile data. The cases and the mix of machines are assumptions: use both to compare two versions of the code, not as the accuracy on
real visitors. `node bench/browsers.mjs` changes the time zone, language, window, zoom and settings of the real browsers of this PC, and
`node bench/load.mjs [--events 100000] [--postgres url]` measures visits per second and latency of a server process over HTTP. `test/bench.test.js` runs
small versions of the first two; the other two are not part of `npm test`.
`test/client.test.js` checks the npm package through its names (`visitorprint`, `visitorprint/server`, `visitorprint/agent`): the server
mounted under a path of a backend's own server, every client call against it with the errors it gets, sealed results with key
rotation and the webhook's signature. Not part of `npm test`, the package was also installed from `npm pack` into an empty
project: `npx visitorprint` served and identified, a strict TypeScript project type-checked against the shipped types, and esbuild
and Vite bundled the agent leaving its two imports from the server alone.
`.github/workflows/ci.yml` runs all but the browser, fingerproxy and p0f tests on Linux with Postgres 18 on every push to `main` and every pull request, and on
Windows the browser tests with the runner's Edge and those behind fingerproxy with Edge, Firefox and WebKit, where a skipped test counts as failed. It builds the
image, waits for its container to be healthy and stops it. It also builds the Android library and publishes it as under [Apps](../README.md#apps); Android lint
fails that build on a call newer than API 21. Nothing is run on a phone there. A CI machine has no GPU and the job no Brave: run `npm test` with `FINGERPROXY_BIN` and `BRAVE_BIN` on a PC with Edge before a release.
`sdk/check` holds the checks of the app libraries, run by hand: `Probe.java` with `AndroidManifest.xml` as an app built with
Gradle 9.9 and the Android Gradle plugin 9.5 that takes the library from Maven, or on an Android phone in Termux (or run
there outside an app, with a made-up Android ID), and `Probe.swift` as an app that takes the Swift package as a dependency
(built with xtool and run on an iPhone) or in the iOS Simulator. How to build and run each is at the top of the file.
