import { createHash } from 'node:crypto';

const isGrease = (value) => (value & 0x0f0f) === 0x0a0a && (value >>> 8) === (value & 0xff);
const hash12 = (value) => createHash('sha256').update(value).digest('hex').slice(0, 12);
const hex16 = (value) => value.toString(16).padStart(4, '0');

export function parseClientHello(buf) {
  try {
    if (!(Buffer.isBuffer(buf) || buf instanceof Uint8Array)) return null;
    const data = Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength);
    if (data.length < 9 || data[0] !== 0x16) return null;
    const recordEnd = 5 + data.readUInt16BE(3);
    if (recordEnd > data.length || data[5] !== 1) return null;
    const handshakeEnd = 9 + data.readUIntBE(6, 3);
    if (handshakeEnd > recordEnd) return null;

    let p = 9;
    let bound = handshakeEnd;
    const need = (n) => { if (n < 0 || p + n > bound) throw new Error('truncated'); };
    const u8 = () => { need(1); return data[p++]; };
    const u16 = () => { need(2); const value = data.readUInt16BE(p); p += 2; return value; };
    const bytes = (n) => { need(n); const value = data.subarray(p, p + n); p += n; return value; };
    const legacyVersion = u16();
    bytes(32);
    bytes(u8());
    const cipherBytes = u16();
    if (cipherBytes % 2) return null;
    const cipherEnd = p + cipherBytes;
    need(cipherBytes);
    const ciphers = [];
    while (p < cipherEnd) ciphers.push(u16());
    bytes(u8());

    const extensions = [];
    let sni = null;
    const alpn = [];
    const sigAlgs = [];
    const supportedVersions = [];
    if (p === handshakeEnd) return { legacyVersion, ciphers, extensions, sni, alpn, sigAlgs, supportedVersions };
    const extensionBytes = u16();
    need(extensionBytes);
    if (p + extensionBytes !== handshakeEnd) return null;
    const extensionEnd = p + extensionBytes;
    bound = extensionEnd;
    while (p < extensionEnd) {
      const type = u16();
      const length = u16();
      const dataEnd = p + length;
      need(length);
      extensions.push(type);
      const oldBound = bound;
      bound = dataEnd;
      if (type === 0x0000) {
        const listLength = u16();
        const listEnd = p + listLength;
        need(listLength);
        if (listEnd !== dataEnd) return null;
        while (p < listEnd) {
          const nameType = u8();
          const nameLength = u16();
          const name = bytes(nameLength).toString('latin1');
          if (nameType === 0 && sni === null) sni = name;
        }
      } else if (type === 0x0010) {
        const listLength = u16();
        const listEnd = p + listLength;
        need(listLength);
        if (listEnd !== dataEnd) return null;
        while (p < listEnd) alpn.push(bytes(u8()).toString('latin1'));
      } else if (type === 0x000d || type === 0x002b) {
        const listLength = type === 0x000d ? u16() : u8();
        const listEnd = p + listLength;
        need(listLength);
        if (listEnd !== dataEnd || listLength % 2) return null;
        const values = type === 0x000d ? sigAlgs : supportedVersions;
        while (p < listEnd) values.push(u16());
      }
      p = dataEnd;
      bound = oldBound;
    }
    return { legacyVersion, ciphers, extensions, sni, alpn, sigAlgs, supportedVersions };
  } catch {
    return null;
  }
}

export function ja4(buf) {
  try {
    const hello = parseClientHello(buf);
    if (!hello) return null;
    const versionMap = new Map([[0x0304, '13'], [0x0303, '12'], [0x0302, '11'], [0x0301, '10'], [0x0300, 's3'], [0x0002, 's2'], [0xfeff, 'd1'], [0xfefd, 'd2'], [0xfefc, 'd3']]);
    const versions = hello.supportedVersions.filter((value) => !isGrease(value));
    const version = versionMap.get(versions.length ? Math.max(...versions) : hello.legacyVersion) ?? '00';
    const ciphers = hello.ciphers.filter((value) => !isGrease(value));
    const extensions = hello.extensions.filter((value) => !isGrease(value));
    const count = (values) => String(Math.min(values.length, 99)).padStart(2, '0');
    const firstAlpn = hello.alpn[0];
    let alpn = '00';
    if (firstAlpn !== undefined) {
      alpn = /^[0-9A-Za-z]$/.test(firstAlpn[0] ?? '') && /^[0-9A-Za-z]$/.test(firstAlpn.at(-1) ?? '')
        ? (firstAlpn.length === 1 ? firstAlpn + firstAlpn : firstAlpn[0] + firstAlpn.at(-1))
        : Buffer.from(firstAlpn, 'latin1').toString('hex').replace(/^([0-9a-f]).*([0-9a-f])$/, '$1$2');
    }
    const a = 't' + version + (hello.sni === null ? 'i' : 'd') + count(ciphers) + count(extensions) + alpn;
    const cipherList = ciphers.map(hex16).sort().join(',');
    const b = cipherList ? hash12(cipherList) : '000000000000';
    const extensionList = extensions.filter((value) => value !== 0x0000 && value !== 0x0010).map(hex16).sort().join(',');
    const sigList = hello.sigAlgs.filter((value) => !isGrease(value)).map(hex16).join(',');
    const c = extensionList ? hash12(sigList ? extensionList + '_' + sigList : extensionList) : '000000000000';
    return a + '_' + b + '_' + c;
  } catch {
    return null;
  }
}

// The part of a JA4 one client keeps across its connections: protocol, version, SNI flag, cipher count, ALPN and
// cipher hash. Extension count and hash are dropped: session resumption adds pre_shared_key / early_data.
// Anything that is not a JA4 string is returned unchanged.
export function ja4Stable(value) {
  const m = typeof value === 'string' && /^([tqd][0-9a-z]{2}[di]\d{2})\d{2}([0-9a-zA-Z]{2})_([0-9a-f]{12})_[0-9a-f]{12}$/.exec(value);
  return m ? m[1] + m[2] + '_' + m[3] : value;
}
