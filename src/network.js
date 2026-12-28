import { readFileSync } from 'node:fs';
import { BlockList, connect, isIP, isIPv4 } from 'node:net';
import { Reader } from 'mmdb-lib';

const ANONYMOUS = ['anonymous_vpn', 'hosting_provider', 'public_proxy', 'residential_proxy', 'tor_exit_node'];
const BLOCKLIST = ['email_spam', 'attack_source'];

// One address or CIDR per line; text after a comma or # is ignored (Apple's relay CSV adds country, region, city).
// Bad lines are skipped; a file without one address is the wrong file.
function readList(file) {
  const list = new BlockList();
  let count = 0;
  for (const line of readFileSync(file, 'utf8').split('\n')) {
    const [address, bits] = line.split(/[,#]/)[0].trim().split('/');
    const family = isIP(address);
    if (!family) continue;
    try {
      list.addSubnet(address, bits === undefined ? (family === 4 ? 32 : 128) : Number(bits || NaN), 'ipv' + family);
      count++;
    } catch {} // prefix out of range or not a number ('1.2.3.0/' must not become /0)
  }
  if (!count) throw new Error(file + ': no addresses');
  return list;
}

// MaxMind-format databases (GeoLite2-ASN, GeoLite2-Country or -City, GeoIP2-Anonymous-IP) merged into one record per IP,
// plus free IP lists { flag: file }: flags such as anonymous_vpn, hosting_provider or tor_exit_node join `anonymous`;
// `relay` (iCloud Private Relay egress ranges) sets `relay`; email_spam and attack_source join `blocklist` (present only
// when such a list is loaded). anonymous / relay are null when nothing could tell.
// Returns null for bad input, and when no database knows the address and no list is loaded.
// ponytail: lists are read at startup; restart after refreshing the files.
export function openGeo(files = [], lists = {}) {
  const readers = files.map(file => new Reader(readFileSync(file)));
  const blocks = Object.entries(lists).map(([flag, file]) => {
    if (flag !== 'relay' && !ANONYMOUS.includes(flag) && !BLOCKLIST.includes(flag)) throw new Error('unknown IP list flag: ' + flag);
    return [flag, readList(file)];
  });
  const hasRelay = Object.hasOwn(lists, 'relay');
  const hasBlocklist = BLOCKLIST.some(flag => Object.hasOwn(lists, flag));
  const hasAnonymous = ANONYMOUS.some(flag => Object.hasOwn(lists, flag)) || readers.some(reader => /Anonymous-IP/i.test(reader.metadata.databaseType));
  return ip => {
    try {
      const family = isIP(ip);
      const records = family ? readers.map(reader => reader.get(ip)).filter(Boolean) : [];
      if (!family || (!records.length && !blocks.length)) return null;
      const record = Object.assign({}, ...records);
      const listed = blocks.filter(([, list]) => list.check(ip, 'ipv' + family)).map(([flag]) => flag);
      return {
        asn: record.autonomous_system_number ?? null,
        asnOrg: record.autonomous_system_organization ?? null,
        country: record.country?.iso_code ?? null,
        anonymous: hasAnonymous ? [...new Set([...ANONYMOUS.filter(flag => record['is_' + flag] === true), ...listed.filter(flag => ANONYMOUS.includes(flag))])] : null,
        relay: hasRelay ? listed.includes('relay') : null,
        ...(hasBlocklist && { blocklist: listed.filter(flag => BLOCKLIST.includes(flag)) }),
      };
    } catch {
      return null;
    }
  };
}

// find's answers, kept until the next quarter of an hour (clocks change only on one). Finding the offsets of the United States
// takes 1.6 ms, and every visit needs them. At most 1,000, because the client chooses the time zone's spelling.
const perQuarterHour = find => {
  const known = new Map();
  let quarter = null;
  return (key, now) => {
    const current = Math.floor(now / 900000);
    if (current !== quarter || known.size >= 1000) { known.clear(); quarter = current; }
    if (!known.has(key)) known.set(key, find(key, now));
    return known.get(key);
  };
};
const utcOffset = perQuarterHour((timeZone, now) => new Intl.DateTimeFormat('en-US', { timeZone, timeZoneName: 'longOffset' }).formatToParts(now).find(part => part.type === 'timeZoneName').value);
const countryOffsets = perQuarterHour((country, now) => new Set((new Intl.Locale('und-' + country).getTimeZones?.() ?? []).map(zone => utcOffset(zone, now))));

// VPN signs: the browser clock fits no timezone of the IP's country, the range is a known VPN (Anonymous-IP database or list),
// a relay (iCloud Private Relay: hides the IP but keeps the region), or the TCP stack p0f saw belongs to another OS than the
// User-Agent claims (a proxy, or a spoofed UA). Free VPN lists include every relay range (measured on X4BNet's), so a relay
// address is not counted as a public VPN.
// Offsets are compared, not zone names, so aliases (Asia/Saigon, Asia/Ho_Chi_Minh) agree. null = nothing could be checked.
// ponytail: country-level only; a City database's time_zone would also catch a clock that is wrong within a large country.
export function detectVpn(ipInfo, timezone, now = Date.now(), userAgent = null, tcp = null) {
  let timezoneMismatch = null;
  try {
    if (ipInfo?.country && typeof timezone === 'string') {
      const offsets = countryOffsets(ipInfo.country, now);
      if (offsets.size) timezoneMismatch = !offsets.has(utcOffset(timezone, now));
    }
  } catch {} // unknown zone or region
  const relay = ipInfo?.relay ?? null;
  const publicVPN = ipInfo?.anonymous ? ipInfo.anonymous.includes('anonymous_vpn') && relay !== true : null;
  const claimed = typeof userAgent === 'string' ? osFamily(userAgent) : null;
  const seen = tcp?.os && !tcp.shared ? osFamily(tcp.os) : null; // shared: p0f saw several OSes behind the address (NAT)
  const methods = { timezoneMismatch, publicVPN, relay, osMismatch: claimed && seen ? claimed !== seen : null };
  return Object.values(methods).every(value => value === null) ? null : { result: Object.values(methods).some(Boolean), methods };
}

// OS family named by a User-Agent or by p0f. Android runs a Linux TCP stack; iPadOS may claim to be a Mac.
const osFamily = name => /windows/i.test(name) ? 'windows' : /mac ?os|iphone|ipad|\bios\b/i.test(name) ? 'apple' : /android|linux|cros/i.test(name) ? 'linux' : null;

// The eight hex groups of an IPv6 address, or null.
export function ipv6Groups(ip) {
  if (typeof ip !== 'string' || !/^[0-9a-f:]+$/i.test(ip) || (ip.match(/::/g) ?? []).length > 1) return null;
  const compressed = ip.includes('::');
  const [head, tail = ''] = ip.split('::');
  const left = head ? head.split(':') : [];
  const right = tail ? tail.split(':') : [];
  if ([...left, ...right].some(group => !/^[0-9a-f]{1,4}$/i.test(group))) return null;
  const missing = 8 - left.length - right.length;
  if ((compressed && missing < 1) || (!compressed && missing !== 0)) return null;
  return [...left, ...Array(compressed ? missing : 0).fill('0'), ...right];
}

// p0f 3 API socket (p0f -s <socket>): the OS p0f inferred from the visitor's TCP packets. 21-byte query, 232-byte reply,
// native (little) endian. null when p0f is unreachable or slow, has not seen the address, or cannot name its OS.
// ponytail: one connection per lookup; keep one socket open and pipeline queries if lookups ever show up in latency.
// The answer is per address (its latest SYN), not per connection; per-connection needs p0f's log (-o) keyed by client port.
export function openP0f(socketPath, { timeout = 250 } = {}) {
  return ip => new Promise(resolve => {
    const v4 = typeof ip === 'string' ? ip.replace(/^::ffff:/i, '') : null;
    const groups = isIPv4(v4) ? null : ipv6Groups(ip);
    if (!isIPv4(v4) && !groups) return resolve(null);
    const query = Buffer.alloc(21);
    query.writeUInt32LE(0x50304601, 0);
    query[4] = groups ? 6 : 4;
    if (groups) groups.forEach((group, i) => query.writeUInt16BE(parseInt(group, 16), 5 + 2 * i));
    else v4.split('.').forEach((part, i) => { query[5 + i] = Number(part); });
    let reply = Buffer.alloc(0);
    const socket = connect(socketPath);
    const done = value => { socket.destroy(); resolve(value); };
    socket.setTimeout(timeout, () => done(null));
    socket.on('error', () => done(null));
    socket.on('close', () => done(null));
    socket.on('data', chunk => {
      reply = Buffer.concat([reply, chunk]);
      if (reply.length < 232) return;
      const text = at => reply.toString('latin1', at, at + 32).split('\0')[0];
      const ok = reply.readUInt32LE(0) === 0x50304602 && reply.readUInt32LE(4) === 0x10 && text(40);
      // last_nat / last_chg: p0f saw IP sharing or an OS change on this address.
      done(ok ? { os: text(40), flavor: text(72) || null, shared: reply.readUInt32LE(28) > 0 || reply.readUInt32LE(32) > 0 } : null);
    });
    socket.write(query); // not end(): p0f drops a client that half-closes before the reply
  });
}
