// JA4H (HTTP client) and JA4T (TCP client) from FoxIO's JA4+ (https://github.com/FoxIO-LLC/ja4), written from its spec and
// checked against its Wireshark test data. JA4+ is under the FoxIO License 1.1, not this project's terms:
// https://github.com/FoxIO-LLC/ja4/blob/main/LICENSE. Non-commercial use only (internal business use that is not monetised
// counts as non-commercial); using it to give value to paying customers, even without showing them the fingerprints, needs
// an OEM licence from FoxIO. JA4+ is patent pending. The server computes these only when started with ja4plus (JA4PLUS=1).
import { createHash } from 'node:crypto';

const hash12 = value => value ? createHash('sha256').update(value).digest('hex').slice(0, 12) : '000000000000';
// ponytail: the nine standard methods; Wireshark also maps WebDAV and other extension methods. Only POST reaches the server.
const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'DELETE', 'CONNECT', 'OPTIONS', 'TRACE', 'PATCH'];

// First language of Accept-Language: letters lowercased, spaces and '-' skipped, anything else as two hex digits, 4 characters.
function language(value) {
  let out = '';
  for (const ch of value) {
    if (ch === ',' || ch === ';' || out.length >= 4) break;
    if (!/[\t\n\v\f\r -]/.test(ch)) out += /[a-z]/i.test(ch) ? ch.toLowerCase() : ch.charCodeAt(0).toString(16).padStart(2, '0');
  }
  return (out + '0000').slice(0, 4);
}

// req: an http.IncomingMessage, or anything with method, httpVersion and rawHeaders ([name, value, ...] as sent).
export function ja4h({ method, httpVersion, rawHeaders }) {
  const names = [], cookies = [];
  let cookie = false, referer = false, lang = '';
  for (let i = 0; i < rawHeaders.length; i += 2) {
    const name = rawHeaders[i], lower = name.toLowerCase();
    if (lower === 'cookie') { cookie = true; cookies.push(...rawHeaders[i + 1].split(';').map(s => s.trim()).filter(s => s.includes('='))); }
    else if (lower === 'referer') referer = true;
    else names.push(name);
    if (lower === 'accept-language' && !lang) lang = rawHeaders[i + 1];
  }
  // By name, as FoxIO's Wireshark plugin sorts (its Zeek script sorts whole pairs, so "id2=1" comes before "id=2").
  const pairs = cookies.map(s => [s.slice(0, s.indexOf('=')), s]).sort((a, b) => (a[0] > b[0]) - (a[0] < b[0]));
  return (METHODS.includes(method.toUpperCase()) ? method.slice(0, 2).toLowerCase() : '00') + (httpVersion.replaceAll('.', '') + '0').slice(0, 2)
    + (cookie ? 'c' : 'n') + (referer ? 'r' : 'n') + String(Math.min(names.length, 99)).padStart(2, '0') + language(lang)
    + '_' + hash12(names.join(',')) + '_' + hash12(pairs.map(p => p[0]).join(',')) + '_' + hash12(pairs.map(p => p[1]).join(','));
}

// syn: the client's SYN as IP + TCP headers (IPv4, or IPv6 without extension headers). Window size, option kinds in order
// (trailing EOL padding included, as Wireshark lists it), MSS and window scale.
export function ja4t(syn) {
  const ip = syn[0] >> 4 === 4 ? (syn[0] & 15) * 4 : syn[0] >> 4 === 6 && syn[6] === 6 ? 40 : -1;
  if (ip < 20 || syn.length < ip + 20) return null;
  const end = ip + (syn[ip + 12] >> 4) * 4;
  if (end > syn.length) return null;
  const kinds = [];
  let mss = 0, scale = 0;
  for (let p = ip + 20; p < end;) {
    const kind = syn[p], length = kind <= 1 ? 1 : p + 1 < end ? syn[p + 1] : 0;
    if ((kind > 1 && length < 2) || p + length > end) break;
    kinds.push(kind);
    if (kind === 2 && length === 4) mss = syn.readUInt16BE(p + 2);
    if (kind === 3 && length === 3) scale = syn[p + 2];
    p += length;
  }
  return syn.readUInt16BE(ip + 14) + '_' + (kinds.join('-') || '00') + '_' + String(mss).padStart(2, '0') + '_' + (scale || '00');
}

// Linux keeps each client's SYN when the listening socket has TCP_SAVE_SYN (27); getsockopt TCP_SAVED_SYN (28) on the
// accepted socket returns it, once. Called through node:ffi (experimental in Node 26, which prints a warning when it loads).
// null where that is missing: other systems, Node without node:ffi.
export function synReader() {
  let set, get;
  try {
    const libc = new (process.platform === 'linux' && process.getBuiltinModule('node:ffi')).DynamicLibrary(null);
    const sockopt = (name, last) => libc.getFunction(name, { arguments: ['int32', 'int32', 'int32', 'buffer', last], return: 'int32' });
    [set, get] = [sockopt('setsockopt', 'uint32'), sockopt('getsockopt', 'buffer')];
  } catch { return null; }
  return {
    save(server) { set(server._handle.fd, 6, 27, Buffer.from(new Int32Array([1]).buffer), 4); },
    read(socket) {
      const fd = socket._handle?.fd, syn = Buffer.alloc(512), length = new Uint32Array([512]);
      if (!(fd >= 0) || get(fd, 6, 28, syn, Buffer.from(length.buffer)) !== 0 || !length[0]) return null;
      return ja4t(syn.subarray(0, length[0]));
    },
  };
}
