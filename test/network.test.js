// Network layer: ASN / VPN lookup on MaxMind's published test databases, same-ASN candidates, HTTP/2 and header-order signals,
// fingerproxy headers, the p0f API and the incognito flag.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { request } from 'node:http';
import { createServer as createNetServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openGeo, detectVpn, openP0f } from '../src/network.js';
import { openStore } from '../src/store.js';
import { identify, checkTampering } from '../src/identify.js';
import { signalsFrom } from '../src/match.js';
import { createServer } from '../src/server.js';

const fx = name => new URL('./fixtures/' + name, import.meta.url);
const fixture = JSON.parse(readFileSync(fx('edge-identify-body.json'), 'utf8'));
const UA = fixture.botd.userAgent.value;
const geo = openGeo([fx('GeoLite2-ASN-Test.mmdb'), fx('GeoLite2-City-Test.mmdb'), fx('GeoIP2-Anonymous-IP-Test.mmdb')]);
const now = 1_700_000_000_000;
// Real values captured from fingerproxy 1.2.3 in front of Edge 159 and Firefox 159.
const EDGE_H2 = '1:65536;2:0;4:6291456;6:262144|15663105|1:1:0:256,3:1:0:220,5:1:0:220|m,a,s,p';
const EDGE_H2_LATER = '1:65536;2:0;4:6291456;6:262144|15663105|1:1:0:256,3:1:0:220,5:1:0:220,7:1:0:220|m,a,s,p';
const FIREFOX_H2 = '1:65536;2:0;4:131072;5:16384|12517377|3:0:0:42,5:0:0:22,7:0:0:42|m,p,a,s';

test('openGeo merges ASN, country and anonymous-IP records', () => {
  assert.deepEqual(geo('1.128.0.1'), { asn: 1221, asnOrg: 'Telstra Pty Ltd', country: null, anonymous: [], relay: null });
  assert.deepEqual(geo('89.160.20.115'), { asn: 29518, asnOrg: 'Bredband2 AB', country: 'SE', anonymous: [], relay: null });
  assert.deepEqual(geo('81.2.69.142'), { asn: null, asnOrg: null, country: 'GB', anonymous: ['anonymous_vpn', 'hosting_provider', 'public_proxy', 'residential_proxy', 'tor_exit_node'], relay: null });
  assert.deepEqual(geo('::ffff:1.2.0.1').anonymous, ['anonymous_vpn']);
  for (const ip of ['127.0.0.1', '10.0.0.1', 'junk', '', null, undefined, 42]) assert.equal(geo(ip), null, String(ip));
  assert.equal(openGeo([fx('GeoLite2-ASN-Test.mmdb')])('1.128.0.1').anonymous, null, 'no Anonymous-IP database: unknown, not "clean"');
});

test('openGeo with free IP lists: Tor exits, VPN and hosting ranges, iCloud Private Relay', () => {
  const dir = mkdtempSync(join(tmpdir(), 'visitorprint-lists-'));
  const file = (name, text) => { const path = join(dir, name); writeFileSync(path, text); return path; };
  try {
    const lists = {
      tor_exit_node: file('tor.txt', '185.220.101.1\n2001:db8:dead::1\n'),
      anonymous_vpn: file('vpn.txt', '# VPN ranges\n172.224.0.0/16\n198.51.100.0/24\n1.2.3.0/\n10.0.0.0/33\nnot an address\n'),
      hosting_provider: file('datacenter.txt', '8.8.8.0/24\r\n'),
      relay: file('relay.csv', '172.224.226.0/27,GB,GB-EN,London,\n2a02:26f7:b3c0:4000::/64,GB,GB-EN,London,\n'),
    };
    const listed = openGeo([], lists);
    const none = { asn: null, asnOrg: null, country: null, anonymous: [], relay: false };
    assert.deepEqual(listed('185.220.101.1'), { ...none, anonymous: ['tor_exit_node'] });
    assert.deepEqual(listed('2001:db8:dead::1').anonymous, ['tor_exit_node']);
    assert.deepEqual(listed('198.51.100.9').anonymous, ['anonymous_vpn']);
    assert.deepEqual(listed('::ffff:8.8.8.8').anonymous, ['hosting_provider'], 'IPv4-mapped address, CRLF list');
    const relay = listed('172.224.226.1');
    assert.deepEqual(relay, { ...none, anonymous: ['anonymous_vpn'], relay: true }, 'free VPN lists include relay ranges');
    assert.equal(listed('2a02:26f7:b3c0:4000::1').relay, true);
    assert.deepEqual(listed('1.2.3.4'), none, "'1.2.3.0/' is skipped, not read as /0");
    assert.deepEqual(listed('10.1.1.1'), none, '/33 is skipped');
    for (const ip of ['junk', '', '1.2.3', null, 42]) assert.equal(listed(ip), null, String(ip));
    assert.deepEqual(detectVpn(relay, 'Europe/London', now), { result: true, methods: { timezoneMismatch: null, publicVPN: false, relay: true, osMismatch: null } }, 'a relay hides the IP but is not a VPN');
    assert.equal(detectVpn(listed('198.51.100.9'), 'UTC', now).methods.publicVPN, true);
    const merged = openGeo([fx('GeoLite2-ASN-Test.mmdb'), fx('GeoLite2-City-Test.mmdb')], { tor_exit_node: lists.tor_exit_node });
    assert.deepEqual(merged('89.160.20.115'), { asn: 29518, asnOrg: 'Bredband2 AB', country: 'SE', anonymous: [], relay: null }, 'no relay list: unknown');
    assert.deepEqual(openGeo([], { relay: lists.relay })('172.224.226.1'), { ...none, anonymous: null, relay: true }, 'a relay list alone says nothing about VPNs');
    const blocked = openGeo([], { email_spam: file('spam.txt', '192.0.2.0/24\n'), attack_source: file('attack.txt', '192.0.2.7\n') });
    assert.deepEqual(blocked('192.0.2.7'), { asn: null, asnOrg: null, country: null, anonymous: null, relay: null, blocklist: ['email_spam', 'attack_source'] }, 'block lists say nothing about VPNs');
    assert.deepEqual(blocked('192.0.2.8').blocklist, ['email_spam']);
    assert.deepEqual(blocked('203.0.113.1').blocklist, []);
    assert.equal(Object.hasOwn(listed('185.220.101.1'), 'blocklist'), false, 'no block list loaded: no field');
    assert.throws(() => openGeo([], { tor_exit_node: file('empty.txt', '# nothing\n') }), /no addresses/);
    assert.throws(() => openGeo([], { vpn: lists.anonymous_vpn }), /unknown IP list flag: vpn/);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});

// Real (not test) databases, e.g. the free DB-IP Lite ASN + Country files (MaxMind format, CC-BY-4.0): GEO_DB=asn.mmdb,country.mmdb
test('openGeo on real databases (GEO_DB)', { skip: !process.env.GEO_DB && 'GEO_DB not set' }, () => {
  const real = openGeo(process.env.GEO_DB.split(','));
  const google = real('8.8.8.8');
  assert.deepEqual([google.asn, google.country], [15169, 'US']);
  assert.match(google.asnOrg, /google/i); // 'Google LLC' in DB-IP, 'GOOGLE' in GeoLite2
  assert.equal(real('2001:4860:4860::8888').asn, 15169);
  const vnpt = real('14.160.0.1'), viettel = real('27.72.0.1');
  assert.deepEqual([vnpt.asn, vnpt.country, viettel.asn, viettel.country], [45899, 'VN', 7552, 'VN']);
  assert.equal(detectVpn(vnpt, 'Asia/Saigon', now).result, false);
  assert.equal(detectVpn(vnpt, 'Europe/Berlin', now).methods.timezoneMismatch, true);
  for (const ip of ['10.0.0.1', '127.0.0.1', '::1']) assert.equal(real(ip), null, ip);
});

test('detectVpn: timezone offset against the IP country, and known VPN ranges', () => {
  const se = { asn: 29518, country: 'SE', anonymous: [] };
  assert.deepEqual(detectVpn(se, 'Europe/Stockholm', now), { result: false, methods: { timezoneMismatch: false, publicVPN: false, relay: null, osMismatch: null } });
  assert.deepEqual(detectVpn(se, 'Europe/Berlin', now), { result: false, methods: { timezoneMismatch: false, publicVPN: false, relay: null, osMismatch: null } }, 'same offset');
  assert.deepEqual(detectVpn(se, 'Asia/Saigon', now), { result: true, methods: { timezoneMismatch: true, publicVPN: false, relay: null, osMismatch: null } });
  assert.equal(detectVpn({ country: 'VN', anonymous: null }, 'Asia/Ho_Chi_Minh', now).methods.timezoneMismatch, false, 'zone aliases agree');
  assert.equal(detectVpn({ country: 'US', anonymous: null }, 'America/Denver', now).result, false, 'any zone of a multi-zone country');
  // Offsets are kept for a quarter of an hour: New York's clocks changed on 2026-03-08 at 07:00 UTC, Bogota's never do.
  const change = Date.UTC(2026, 2, 8, 7), mismatch = (country, zone, at) => detectVpn({ country, anonymous: null }, zone, at).methods.timezoneMismatch;
  for (const at of [change - 1, change, change - 1]) assert.equal(mismatch('CO', 'America/New_York', at), at >= change, 'the visit\'s own time counts');
  assert.deepEqual(detectVpn({ country: null, anonymous: ['anonymous_vpn'] }, 'UTC', now), { result: true, methods: { timezoneMismatch: null, publicVPN: true, relay: null, osMismatch: null } });
  assert.deepEqual(detectVpn({ country: 'SE', anonymous: null }, 'Mars/Base', now), null, 'bad zone and no VPN data: unknown');
  for (const info of [null, undefined, { asn: 1 }]) assert.equal(detectVpn(info, 'UTC', now), null);
});

test('detectVpn: OS of the TCP stack (p0f) against the User-Agent', () => {
  const os = (userAgent, tcp) => detectVpn(null, null, now, userAgent, tcp)?.methods.osMismatch ?? null;
  const linux = { os: 'Linux', flavor: '2.2.x-3.x', shared: false };
  const windows = { os: 'Windows', flavor: 'NT kernel 5.x', shared: false };
  assert.deepEqual(detectVpn(null, null, now, UA, linux), { result: true, methods: { timezoneMismatch: null, publicVPN: null, relay: null, osMismatch: true } }, 'Windows UA over a Linux TCP stack');
  assert.equal(os(UA, windows), false);
  assert.equal(os('Mozilla/5.0 (Linux; Android 14; Pixel 8) Chrome/159.0 Mobile', linux), false, 'Android runs a Linux TCP stack');
  assert.equal(os('Mozilla/5.0 (Linux; Android 14; Pixel 8) Chrome/159.0 Mobile', { os: 'Android', flavor: '4.x', shared: false }), false, 'p0f may name Android itself');
  assert.equal(os('Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Safari/604.1', { os: 'Mac OS X', flavor: '10.x', shared: false }), false);
  assert.equal(os('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15', { os: 'iOS', flavor: 'iPhone or iPad', shared: false }), false, 'iPadOS claims to be a Mac');
  assert.equal(os('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/605.1.15', windows), true);
  assert.equal(os(UA, { ...linux, shared: true }), null, 'several OSes behind the address (NAT): unknown');
  assert.equal(os(UA, { os: 'FreeBSD', flavor: '', shared: false }), null, 'family not compared');
  for (const userAgent of ['curl/8', null]) assert.equal(os(userAgent, linux), null);
  assert.equal(detectVpn(null, null, now, UA, null), null);
});

test('openP0f speaks the p0f 3 API (fake p0f on a local socket)', async () => {
  const path = process.platform === 'win32' ? '\\\\.\\pipe\\visitorprint-p0f-' + process.pid : join(tmpdir(), 'visitorprint-p0f-' + process.pid + '.sock');
  const reply = (status, os = '', flavor = '', nat = 0) => {
    const r = Buffer.alloc(232);
    r.writeUInt32LE(0x50304602, 0);
    r.writeUInt32LE(status, 4);
    r.writeUInt32LE(nat, 28);
    r.write(os, 40, 'latin1');
    r.write(flavor, 72, 'latin1');
    return r;
  };
  // Keyed by the address bytes of the query.
  const answers = {
    cb007107: reply(0x10, 'Linux', '2.2.x-3.x'),
    cb007108: reply(0x10, 'Windows', 'NT kernel 5.x', 1700000000),
    cb007109: reply(0x20),
    cb00710b: reply(0x10, 'Linux', '3.11 and newer'),
    '20010db8000000000000000000000001': reply(0x10, 'Mac OS X', '10.x'),
  };
  const queries = [];
  const server = createNetServer(socket => socket.on('error', () => {}).on('data', query => {
    const hex = query.toString('hex');
    queries.push(hex);
    const key = hex.slice(10, query[4] === 4 ? 18 : 42);
    if (key === 'cb00710a') return; // p0f never answers
    const answer = answers[key] ?? reply(0);
    if (key === 'cb00710b') { socket.write(answer.subarray(0, 100)); setTimeout(() => socket.write(answer.subarray(100)), 20); }
    else socket.write(answer);
  }));
  await new Promise(resolve => server.listen(path, resolve));
  try {
    const p0f = openP0f(path, { timeout: 200 });
    assert.deepEqual(await p0f('203.0.113.7'), { os: 'Linux', flavor: '2.2.x-3.x', shared: false });
    assert.equal(queries.at(-1), '01463050' + '04' + 'cb007107' + '00'.repeat(12), 'magic (little endian), type, address');
    assert.deepEqual(await p0f('::ffff:203.0.113.8'), { os: 'Windows', flavor: 'NT kernel 5.x', shared: true }, 'p0f saw NAT');
    assert.deepEqual(await p0f('2001:db8::1'), { os: 'Mac OS X', flavor: '10.x', shared: false });
    assert.equal(queries.at(-1), '01463050' + '06' + '20010db8000000000000000000000001');
    assert.deepEqual(await p0f('203.0.113.11'), { os: 'Linux', flavor: '3.11 and newer', shared: false }, 'reply split in two');
    assert.equal(await p0f('203.0.113.9'), null, 'host not seen');
    const started = Date.now();
    assert.equal(await p0f('203.0.113.10'), null, 'p0f too slow');
    assert.ok(Date.now() - started < 1000);
    const sent = queries.length;
    for (const ip of ['junk', '', null, '1.2.3', '300.1.1.1', 'fe80::1%eth0']) assert.equal(await p0f(ip), null);
    assert.equal(queries.length, sent, 'invalid addresses are not sent');
  } finally { await new Promise(resolve => server.close(resolve)); }
  assert.equal(await openP0f(path + '-missing')('203.0.113.7'), null, 'p0f not running');
});

test('store: same-ASN visitors are candidates, ranked after same /24', () => {
  const store = openStore(':memory:');
  const ev = (id, ts, ipPrefix, asn, ja4 = 'other') => store.saveEvent({ requestId: id, visitorId: id, timestamp: ts, ipPrefix, ja4, ipInfo: asn ? { asn } : null, signals: { k: id } });
  ev('sameNet', 100, '1.128.0', 1221);
  ev('sameAsn', 300, '1.130.5', 1221);
  ev('otherAsn', 400, '12.81.92', 7018);
  ev('sameJa4', 500, '9.9.9', null, 't13d1516h2_8daaf6152771_aaaaaaaaaaaa');
  const ids = o => store.candidates({ since: 0, ...o }).map(c => c.visitorId);
  assert.deepEqual(ids({ ipPrefix: '1.140.0', asn: 1221, ja4: null }), ['sameAsn', 'sameNet']);
  assert.deepEqual(ids({ ipPrefix: '1.128.0', asn: 1221, ja4: 't13d1517h2_8daaf6152771_bbbbbbbbbbbb' }), ['sameNet', 'sameAsn', 'sameJa4'], '/24, then ASN, then JA4');
  assert.deepEqual(ids({ ipPrefix: '1.128.0', asn: 1221, ja4: null, limit: 1 }), ['sameNet'], 'limit keeps the closest network');
  assert.deepEqual(ids({ ipPrefix: null, asn: null, ja4: null }), []);
  store.close();
});

test('identify: a visitor moving to another /24 of the same ASN is matched; event carries network data', async () => {
  const store = openStore(':memory:');
  const run = (ip, body = fixture) => identify({ store, body, ip, userAgent: UA, ja4: null, ipInfo: geo(ip), tokenSecret: 's', now });
  const a = await run('1.128.0.1');
  assert.deepEqual(a.event.ipInfo, { asn: 1221, asnOrg: 'Telstra Pty Ltd', country: null, anonymous: [], relay: null });
  assert.deepEqual(a.event.vpn, { result: false, methods: { timezoneMismatch: null, publicVPN: false, relay: null, osMismatch: null } }, 'no country: clock not checked');
  assert.equal(a.event.incognito, null);
  const moved = await run('1.140.0.1');
  assert.equal(moved.event.method, 'fuzzy');
  assert.equal(moved.event.visitorId, a.event.visitorId);
  assert.equal((await run('12.81.92.1')).event.method, 'new', 'other ASN, other /24, no JA4: not a candidate');
  const vpn = await run('81.2.69.142', { ...fixture, incognito: true });
  assert.deepEqual(vpn.event.vpn, { result: true, methods: { timezoneMismatch: true, publicVPN: true, relay: null, osMismatch: null } }, 'GB exit IP, Asia/Saigon clock');
  assert.equal(vpn.event.incognito, true);
  assert.equal((await run('1.128.0.1', { ...fixture, incognito: 'yes' })).event.incognito, null);
  store.close();
});

test('HTTP/2 and header-order signals; HTTP/2 tampering', () => {
  const base = signalsFrom({ components: {}, http2: EDGE_H2, headerOrder: 'host,user-agent' });
  assert.equal(signalsFrom({ components: {}, http2: EDGE_H2_LATER }).http2, base.http2, 'PRIORITY frames grow per stream; ignored');
  assert.notEqual(signalsFrom({ components: {}, http2: FIREFOX_H2 }).http2, base.http2);
  assert.match(base.headerOrder, /^[0-9a-f]{12}$/);
  assert.deepEqual(Object.keys(signalsFrom({ components: {}, http2: '', headerOrder: null })), []);
  const firefoxUA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:159.0) Gecko/20100101 Firefox/159.0';
  const reasons = (userAgent, http2) => checkTampering({ components: {}, botd: {}, userAgent, ja4: null, http2, bot: { result: 'notDetected' } }).reasons;
  assert.deepEqual(reasons(UA, EDGE_H2), []);
  assert.deepEqual(reasons(firefoxUA, FIREFOX_H2), []);
  assert.deepEqual(reasons(UA, FIREFOX_H2), ['http2_ua_mismatch'], 'Chrome UA over a Firefox HTTP/2 stack');
  assert.deepEqual(reasons(firefoxUA, EDGE_H2), ['http2_ua_mismatch']);
  assert.deepEqual(reasons('curl/8', EDGE_H2), [], 'unknown client: no rule');
  assert.deepEqual(reasons(UA, 'garbage'), []);
});

function post(url, headers) {
  return new Promise((resolve, reject) => {
    const req = request(url + '/identify', { method: 'POST', agent: false, headers: { 'content-type': 'application/json', 'user-agent': UA, ...headers } }, res => {
      const chunks = [];
      res.on('data', chunk => chunks.push(chunk));
      res.on('end', () => resolve(JSON.parse(Buffer.concat(chunks).toString())));
    });
    req.on('error', reject);
    req.end(JSON.stringify(fixture));
  });
}

test('server behind fingerproxy: right-most X-Forwarded-For hop, fingerproxy headers, ASN lookup', async () => {
  const store = openStore(':memory:');
  const app = createServer({ store, tokenSecret: 's', apiKey: 'k', fingerproxy: true, geo });
  const { url } = await app.listen(0, '127.0.0.1');
  try {
    const event = async headers => store.getEvent((await post(url, headers)).requestId);
    const h2 = await event({ 'x-forwarded-for': '6.6.6.6, 1.128.0.1', 'x-ja4-fingerprint': 't13d1516h2_8daaf6152771_806a8c22fdea', 'x-ja4': 'spoofed', 'x-http2-fingerprint': EDGE_H2 });
    assert.equal(h2.ip, '1.128.0.1', 'the left entry came from the client');
    assert.equal(h2.ipInfo.asn, 1221);
    assert.equal(h2.ja4, 't13d1516h2_8daaf6152771_806a8c22fdea', 'x-ja4 from the client is ignored');
    assert.equal(h2.http2, EDGE_H2);
    assert.equal(h2.headerOrder, null, 'a proxy rewrites header order');
    const h1 = await event({ 'x-forwarded-for': '1.128.0.1', 'x-ja4-fingerprint': 't13d2012h1_2b729b4bf6f3_36bf25f296df', 'x-http2-fingerprint': 'client-supplied' });
    assert.equal(h1.http2, null, 'HTTP/1.1 client: fingerproxy passes a client X-HTTP2-Fingerprint through');
    const direct = await event({});
    assert.equal(direct.ip, '127.0.0.1');
  } finally { await app.close(); store.close(); }
});

test('server asks p0f about the client address, also behind a proxy', async () => {
  const store = openStore(':memory:');
  const asked = [];
  const p0f = async ip => { asked.push(ip); return { os: 'Linux', flavor: '2.2.x-3.x', shared: false }; };
  const app = createServer({ store, tokenSecret: 's', apiKey: 'k', fingerproxy: true, p0f });
  const { url } = await app.listen(0, '127.0.0.1');
  try {
    const e = store.getEvent((await post(url, { 'x-forwarded-for': '1.128.0.1' })).requestId);
    assert.deepEqual(asked, ['1.128.0.1'], 'p0f runs where the client connects and is asked about the client');
    assert.deepEqual(e.tcp, { os: 'Linux', flavor: '2.2.x-3.x', shared: false });
    assert.deepEqual(e.vpn, { result: true, methods: { timezoneMismatch: null, publicVPN: null, relay: null, osMismatch: true } }, 'Windows UA, Linux TCP');
  } finally { await app.close(); store.close(); }
});

test('server without a proxy: forwarded headers ignored, header order recorded', async () => {
  const store = openStore(':memory:');
  const app = createServer({ store, tokenSecret: 's', apiKey: 'k', geo });
  const { url } = await app.listen(0, '127.0.0.1');
  try {
    const e = store.getEvent((await post(url, { 'x-forwarded-for': '1.128.0.1', 'x-ja4-fingerprint': 'x', 'x-http2-fingerprint': EDGE_H2, cookie: '_fpv=x' })).requestId);
    assert.match(e.ip, /127\.0\.0\.1$/);
    assert.equal(e.ipInfo, null);
    assert.equal(e.ja4, null);
    assert.equal(e.http2, null);
    assert.equal(e.headerOrder, 'content-type,user-agent,x-forwarded-for,x-ja4-fingerprint,x-http2-fingerprint,host,connection,content-length', 'cookie left out');
  } finally { await app.close(); store.close(); }
});
