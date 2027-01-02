# Signals

Part of the [visitorprint documentation](../README.md).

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
  Those 3 s cover the file-system call in every browser: in Firefox on a 16-thread CPU with 96 busy processes it took 4.5 s
  in 1 of 22 runs. An answer that comes after them is not lost: the requests built from then on send it.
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

The agent sends its checks next to the components, not in them. Only one changes the visitor's signals: a canvas with noise is compared as "has noise" (see [Matching](matching.md)). Measured on
one PC through the agent and server: Edge 159 with `--disable-gpu` renders WebGL with SwiftShader (`virtualMachine: true`),
with its GPU `false`. A `console.table` took 0 ms in Edge 159 and Firefox 159 and 2-5 ms with DevTools open, and also under
Playwright on Edge and WebKit, which listen to the console (Playwright's Firefox does not). The canvas came back changed in
Brave 1.101 (165 of 256 pixels) and Firefox with `resistFingerprinting` (all of them), unchanged in Edge, Firefox and WebKit,
private windows included. Every checked API was native in Edge, Brave, Firefox and WebKit; the end-to-end test's spoofing
script was caught on all five APIs it replaces, and so were the same overrides wrapped in a `Proxy`, one set on `navigator`
itself, and a stealth-plugin getter behind a patched `Function.prototype.toString`. Velocity is counted through the visitor, IP and linkedId indexes, over at most 10,000 earlier events per key (past that the 24-hour count is left
out; Fingerprint leaves it out past 20,000).
