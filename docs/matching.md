# How a visitor is identified

Part of the [visitorprint documentation](../README.md).

1. **Stored ID.** The signed token lives in an httpOnly cookie, `localStorage` and IndexedDB. Any valid copy wins (`method: stored`).
   An app without its token is found by its device ID (`method: device`, see [Apps](../README.md#apps)) and goes no further.
2. **Fuzzy match.** With no token: candidates are visitors with stored events (`RETENTION_DAYS`, 90 days by default) from the same IPv4 /24 (IPv6 /64; phones only the
   last 30 days), or in the last 30 days from the same ASN or with the same stable JA4. Each signal is hashed; similarity is the weighted share of equal signals (canvas, WebGL, audio
   and fonts weigh most; timezone, language and screen weigh little). Only signals both visits have are compared, so both must share at least 70% (by weight) of the richer visit’s signals, else a visit sending two or three guessable signals would match anyone on its /24; component names other than FingerprintJS’s own, `phoneScreen` and `moreFonts` are ignored. The best of each candidate's last 3 matching visits
   counts. Another browser family, a phone of another screen width, another graphics card, another amount of memory, an older version of the operating system or, in browsers that report memory, another number of CPU cores never matches (a signal only one visit has does not count as different).
   The graphics card is compared by model and chip ID, so a driver update, which changes the WebGL renderer text, is not another card. A PC that switches between its integrated and its discrete card, or falls back to software rendering, keeps its visitorId on the same IP address when it reports memory and everything outside the graphics signals (WebGL, canvas) is equal.
   From another address of the same /24, where a colleague's PC of the same model is as likely as the visitor, another number of CPU cores never matches in any browser, and at most one of these groups may have changed: fonts, screen, time zone and languages. On the same address at most two of them may. The text widths FingerprintJS measures (`fontPreferences`) belong to no group: browser zoom changes them together with the screen resolution. So a colleague's PC of the same model that differs only in zoom merges when neither has a stored ID. At equal scores the visitor last seen on the same IP address wins. A candidate last seen more than 30 days ago needs a score ≥ 0.90 on the same address and ≥ 0.95 on another. For Brave (named in its client hints;
   its User-Agent is Chrome's) the signals it randomises per session are left out: canvas, audio, plugins, CPU count and
   memory. A candidate from the same /24 needs a
   score ≥ 0.80; one that shares only the ASN or the JA4 needs ≥ 0.95 (or, below that, FingerprintJS's font list or the screen resolution as the only difference and no other visitor looked up within 0.10) and the same time zone, languages, CPU core count and additional fonts (`moreFonts`), because thousands of browsers share those (see
   [Accuracy](#accuracy)), so those are looked up, through an index, among visits with the visitor's browser and canvas only (when both
   visits have a canvas, 0.95 needs both). A visit without a canvas (Safari 17+, Brave) is not looked up on other networks: it has too few signals left to tell two machines of one model apart. On every network the newest 1,000 visits sharing all heavy signals (browser, canvas, WebGL, audio, fonts, font preferences, JA4) are read first, then the newest 1,000 of the network; the best 500 are compared. A busy network therefore neither pushes a returning visitor out nor slows the lookup (see [Performance](performance.md)). A returning visitor whose heavy signals changed is found only among those newest 1,000 visits of its network. The best score that passes its bar reuses the old ID.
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
   Noise that an extension or a browser setting adds to the canvas differs from visit to visit, so a canvas that reads back altered (`checks.canvasNoise`) is compared as "has noise", not by its picture.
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
| **Same /24 at 0.80, ASN or JA4 only at 0.95 (default)** | **82.8%** | **1.8%** | 15.4% | 3.8% | 3.11 |
| Same /24 at 0.80, ASN or JA4 only at 0.90 | 82.3% | 4.5% | 13.3% | 6.5% | 2.85 |
| Same /24 at 0.85, ASN or JA4 only at 0.95 | 81.7% | 1.8% | 16.6% | 3.7% | 3.26 |
| Same /24 at 0.75, ASN or JA4 only at 0.95 | 83.8% | 2.1% | 14.1% | 4.2% | 2.96 |

Candidates from other networks are looked up by browser and canvas in every row, as the server does.
"First visits merged" is the share of 2,273 first visits (or returns after 30+ days) given an existing browser's ID. For
comparison, a hash of all signals (the visitorId of open-source FingerprintJS) stays the same for 51.8% of returning visits and
merges 2.2% of first visits. A proxy, not production accuracy: 2016 signals (Flash fonts, no audio; 75% of rows lack WebGL),
the timezone as a UTC offset, IPs hashed one per address, so a /24 holds only the browsers behind one address (behind a
carrier-grade NAT it holds far more, which is why the same-network bar is not 0.75), no memory, CPU core count, OS version or additional fonts (so the table does not measure the rules on those, nor the one on two graphics cards), no
ASN, and the browser family in place of the JA4 (every user of a browser is a candidate), and few phones (38 of the 1,819
browsers; phones match only on their own address on IPv4, their /64 on IPv6). A browser that keeps its storage keeps its ID;
the table is the worst case.

Accepting a lone change of the fonts or the screen on another network brought 82.0% to 82.8% (196 visits found, 7 lost; first visits merged 3.7% to 3.8%). It was chosen on this
dataset, but it also helped in each half of the browsers replayed alone (83.4% to 84.4%, 80.1% to 80.9%) and with visits every 1, 7 or 14 days (0.4 to 1.3 points). Tried and
not used: the same for plugins (139 visits found, 90 lost), and a changed canvas on another network, whose gain came almost only from
32 browsers that alter their canvas. The dataset does not say which browsers do that. Picked afterwards (three or more canvases, at least half the fingerprints with one no other browser has)
and compared by their noise, they would bring the 82.8% to 84.8%; that is an estimate, not in the table.

The 0.95 bar costs returning visitors on a new network: on the Edge test fixture a trip abroad (timezone, language and locale
changed) scores 0.92 and a browser update that changes the audio 0.93, so on another network without the stored ID they get a new
visitorId; on the same /24 they still match. Live browsers (end-to-end tests, one PC): Edge, Firefox and WebKit each
re-identified themselves after a timezone/locale/window change (0.88-0.93) and in private windows, and were never merged with
each other. Six Chrome versions on that PC (151 to 161, automated, one JA4 family): updates changed only the audio (151 to 153) and canvas (157 to 159) signals; the worst pair, 151 against 159, scores 0.84, which the 0.80 bar accepts on the same /24.

`test/cases.test.js` states for 139 situations whether a visitor without its stored ID is recognised: updates of the browser, the
system and the graphics driver, a second graphics card, monitors, trips, VPNs, installed fonts, private windows, phones, long
breaks, and other machines of the same model. Of these, 79 returning visitors keep their visitorId and 40 strangers get their own; the other 20
are listed as known limits: 14 returning visitors that get a new visitorId (such as a browser update on another network, a memory upgrade, or a
phone that moved from Wi-Fi to mobile data) and 6 pairs of strangers that share one (such as two phones of one model behind one
address). They stay because joining the first kind would join strangers with a machine of the same model, and because the second kind sends the same signals.
With `MATCH_LINKED_ID=1` and a signed-in account 12 of the 14 keep their visitorId; the other two are changed hardware (more memory, a second graphics card
together with a monitor).

Live traffic was not measured (there was none). Once a server has visits, `node bench/live.mjs visitorprint.db` (or a
`postgres://` URL; `--days`, `--threshold` and `--wide` try other settings) measures it: it replays the stored visits whose visitor is known for certain, because
they came with a trusted stored ID or began a new visitor, as if none had a stored ID, and reports for computers and phones how
often each got the same visitorId, another visitor's or a new one, and which signals had changed on the visits not recognised. It writes no
visits, but opening the database of an older version adds the missing columns, tables and indexes, as starting the server does. A visitor who had cleared the stored ID counts as two, so the share of wrong matches it gives is an upper limit.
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
