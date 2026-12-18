import { readFileSync } from 'node:fs';
import { connect, isIPv4 } from 'node:net';
import { Reader } from 'mmdb-lib';

const ANONYMOUS = ['anonymous_vpn', 'hosting_provider', 'public_proxy', 'residential_proxy', 'tor_exit_node'];

// MaxMind-format databases (GeoLite2-ASN, GeoLite2-Country or -City, GeoIP2-Anonymous-IP) merged into one record per IP.
// Returns null when no database knows the address (private ranges, loopback, bad input).
export function openGeo(files) {
  const readers = files.map(file => new Reader(readFileSync(file)));
  const hasAnonymous = readers.some(reader => /Anonymous-IP/i.test(reader.metadata.databaseType));
  return ip => {
    try {
      const records = readers.map(reader => reader.get(ip)).filter(Boolean);
      if (!records.length) return null;
      const record = Object.assign({}, ...records);
      return {
        asn: record.autonomous_system_number ?? null,
        asnOrg: record.autonomous_system_organization ?? null,
        country: record.country?.iso_code ?? null,
        anonymous: hasAnonymous ? ANONYMOUS.filter(flag => record['is_' + flag] === true) : null,
      };
    } catch {
      return null;
    }
  };
}

const utcOffset = (timeZone, now) => new Intl.DateTimeFormat('en-US', { timeZone, timeZoneName: 'longOffset' }).formatToParts(now).find(part => part.type === 'timeZoneName').value;

// VPN signs: the browser clock fits no timezone of the IP's country, the range is a known VPN (Anonymous-IP database), or the
// TCP stack p0f saw belongs to another OS than the User-Agent claims (a proxy, or a spoofed UA).
// Offsets are compared, not zone names, so aliases (Asia/Saigon, Asia/Ho_Chi_Minh) agree. null = nothing could be checked.
// ponytail: country-level only; a City database's time_zone would also catch a clock that is wrong within a large country.
export function detectVpn(ipInfo, timezone, now = Date.now(), userAgent = null, tcp = null) {
  let timezoneMismatch = null;
  try {
    const zones = ipInfo?.country ? new Intl.Locale('und-' + ipInfo.country).getTimeZones?.() ?? [] : [];
    if (typeof timezone === 'string' && zones.length) {
      const own = utcOffset(timezone, now);
      timezoneMismatch = !zones.some(zone => utcOffset(zone, now) === own);
    }
  } catch {} // unknown zone or region
  const publicVPN = ipInfo?.anonymous?.includes('anonymous_vpn') ?? null;
  const claimed = typeof userAgent === 'string' ? osFamily(userAgent) : null;
  const seen = tcp?.os && !tcp.shared ? osFamily(tcp.os) : null; // shared: p0f saw several OSes behind the address (NAT)
  const methods = { timezoneMismatch, publicVPN, osMismatch: claimed && seen ? claimed !== seen : null };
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
