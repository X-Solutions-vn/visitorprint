import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { ja4, ja4Stable, parseClientHello } from '../src/ja4.js';

const u16 = (n) => [n >> 8, n & 255];
const ext = (type, data) => [...u16(type), ...u16(data.length), ...data];
const sni = (host) => { const name = [...Buffer.from(host, 'latin1')]; const entry = [0, ...u16(name.length), ...name]; return [...u16(entry.length), ...entry]; };
const alpn = (...protocols) => { const entries = protocols.flatMap((p) => { const bytes = [...Buffer.from(p, 'latin1')]; return [bytes.length, ...bytes]; }); return [...u16(entries.length), ...entries]; };
const sigs = (...values) => [...u16(values.length * 2), ...values.flatMap(u16)];
const versions = (...values) => [values.length * 2, ...values.flatMap(u16)];
function hello({ version = 0x0303, ciphers = [], extensions = [], compression = [0] } = {}) {
  const body = [...u16(version), ...Array(32).fill(0), 0, ...u16(ciphers.length * 2), ...ciphers.flatMap(u16), compression.length, ...compression];
  const extBytes = extensions.flat();
  if (extensions.length) body.push(...u16(extBytes.length), ...extBytes);
  const handshake = [1, (body.length >> 16) & 255, (body.length >> 8) & 255, body.length & 255, ...body];
  return Buffer.from([0x16, 3, 1, ...u16(handshake.length), ...handshake]);
}
const h12 = (s) => requireHash(s);
import { createHash } from 'node:crypto';
function requireHash(s) { return createHash('sha256').update(s).digest('hex').slice(0, 12); }

test('captured ClientHellos', () => {
  assert.equal(ja4(fs.readFileSync(new URL('./fixtures/edge-hello.bin', import.meta.url))), 't13d1516h2_8daaf6152771_806a8c22fdea');
  assert.equal(ja4(fs.readFileSync(new URL('./fixtures/node-hello.bin', import.meta.url))), 't13d521100_b262b3658495_8e6e362c5eac');
});

test('GREASE, SNI, ALPN and signature algorithms', () => {
  const buf = hello({ version: 0x0303, ciphers: [0x0a0a, 0x002f, 0x0035], extensions: [ext(0x1a1a, []), ext(0, sni('a.b')), ext(0x10, alpn('h2')), ext(0x0d, sigs(0x0401))] });
  const parsed = parseClientHello(buf);
  assert.deepEqual(parsed.ciphers, [0x0a0a, 0x002f, 0x0035]);
  assert.equal(parsed.sni, 'a.b');
  assert.deepEqual(parsed.alpn, ['h2']);
  assert.equal(ja4(buf), 't12d0203h2_' + h12('002f,0035') + '_' + h12('000d_0401'));
});

test('TLS 1.2, no extensions, ALPN hex and count cap', () => {
  assert.equal(ja4(hello({ version: 0x0303, ciphers: [0xc02f, 0x009c], extensions: [ext(0x000a, []), ext(0x000d, sigs(0x0401))] })), 't12i020200_' + h12('009c,c02f') + '_' + h12('000a,000d_0401'));
  assert.equal(ja4(hello({ ciphers: [0x002f] })), 't12i010000_' + h12('002f') + '_000000000000');
  assert.equal(ja4(hello({ ciphers: [], extensions: [ext(0, sni('a.b')), ext(0x10, alpn('h2'))] })), 't12d0002h2_000000000000_000000000000');
  assert.ok(ja4(hello({ ciphers: [0x002f], extensions: [ext(0x10, alpn('!'))] })).startsWith('t12i010121_'));
  const many = hello({ ciphers: Array(100).fill(0x002f) });
  assert.equal(ja4(many).slice(4, 6), '99');
});

test('supported versions and malformed inputs', () => {
  assert.equal(ja4(hello({ version: 0x1234, ciphers: [0x1301], extensions: [ext(0x0033, []), ext(0x000a, []), ext(0x002b, versions(0x0304))] })), 't13i0103' + '00_' + h12('1301') + '_' + h12('000a,002b,0033'));
  assert.equal(ja4(hello({ version: 0x1234, ciphers: [0x1301], extensions: [ext(0x002b, versions(0x0303, 0x7a7a, 0x0304))] })).slice(0, 3), 't13');
  const valid = hello({ ciphers: [0x002f] });
  for (let i = 0; i < valid.length; i++) assert.equal(ja4(valid.subarray(0, i)), null);
  for (const value of [Buffer.from('GET / HTTP/1.1\r\n'), Buffer.alloc(0), null, undefined, Buffer.from([0x16, 3, 1, 0, 4, 2, 0, 0, 0])]) {
    assert.equal(ja4(value), null);
  }
});

test('GREASE in signature_algorithms is ignored (FoxIO upstream capture)', () => {
  // pcap/sigalg-grease.pcapng from FoxIO-LLC/ja4, expected value from zeek/testing/Baseline/tests.ja4-tls-grease
  const buf = fs.readFileSync(new URL('./fixtures/foxio-sigalg-grease.bin', import.meta.url));
  assert.equal(parseClientHello(buf).sigAlgs[0], 0x0a0a);
  assert.equal(ja4(buf), 't13d1517h2_8daaf6152771_cb7bf5808d99');
  assert.equal(ja4(hello({ ciphers: [0x002f], extensions: [ext(0x0d, sigs(0x7a7a, 0x0401))] })), ja4(hello({ ciphers: [0x002f], extensions: [ext(0x0d, sigs(0x0401))] })));
});

test('ja4Stable drops extension count and hash, keeps everything else', () => {
  assert.equal(ja4Stable('t13d1516h2_8daaf6152771_806a8c22fdea'), 't13d15h2_8daaf6152771');
  assert.equal(ja4Stable('t13d1517h2_8daaf6152771_cb7bf5808d99'), 't13d15h2_8daaf6152771');
  assert.equal(ja4Stable('t13d521100_b262b3658495_8e6e362c5eac'), 't13d5200_b262b3658495');
  assert.notEqual(ja4Stable('t13d1516h2_8daaf6152771_806a8c22fdea'), ja4Stable('t13d1516h1_8daaf6152771_806a8c22fdea'));
  for (const v of [null, undefined, '', 'jaA', 't13d1516h2_8daaf6152771', 42]) assert.equal(ja4Stable(v), v);
});
