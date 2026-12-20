import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createServer as createNetServer, connect } from 'node:net';
import { connect as tlsConnect } from 'node:tls';
import { readFileSync } from 'node:fs';
import { ja4h, ja4t, synReader } from '../src/ja4plus.js';
import { createServer } from '../src/server.js';
import { openStore } from '../src/store.js';

const h12 = s => createHash('sha256').update(s).digest('hex').slice(0, 12);
const ZERO = '_000000000000_000000000000';
// Headers as "Name: value"; without a value the name alone (values only matter for Cookie and Accept-Language).
const req = (method, httpVersion, ...lines) => ({ method, httpVersion, rawHeaders: lines.flatMap(l => l.includes(': ') ? l.split(/: (.*)/s, 2) : [l, 'x']) });

// Expected values from FoxIO's Wireshark plugin test data (wireshark/test/testdata/*.json in FoxIO-LLC/ja4), with the
// request heads read from the matching captures in its pcap/ directory.
test('JA4H matches FoxIO test data', () => {
  assert.equal(ja4h(req('GET', '1.1', 'Host: localhost:8000', 'User-Agent: curl/8.1.2', 'Accept: */*', 'Referer: https://fake.example',
    'Cookie: yummy_cookie=choco; tasty_cookie=strawberry', 'Accept-Language: da, en-GB;q=0.8, en;q=0.7')), 'ge11cr04da00_8ddaef5d77af_280f366eaa04_c2fb0fe53442');
  assert.equal(ja4h(req('GET', '1.0', 'User-Agent: ')), 'ge10nn010000_b8bcd45ac095' + ZERO);
  const languages = { 'en-u-s': 'enus', 'e-n-U-S': 'enus', 'en - US': 'enus', 'da, en-GB;q=0.8, en;q=0.7': 'da00', 'en-US,en;q=0.9': 'enus', 'ru-RU': 'ruru', da: 'da00', '*': '2a00' };
  for (const [value, code] of Object.entries(languages)) {
    assert.equal(ja4h(req('GET', '1.1', 'Host: example.com', 'User-Agent: ja4h-test', 'Accept-Language: ' + value)), 'ge11nn03' + code + '_ea59799162d6' + ZERO, value);
  }
  const http1 = {
    po11nn050000_530ceba2075f: ['POST', 'Host', 'Accept', 'User-Agent', 'Content-Type', 'Content-Length'],
    he11nn05enus_6f8992deff94: ['HEAD', 'Host', 'Connection', 'User-Agent', 'Accept-Encoding', 'Accept-Language: en-US'],
    ge11nn040000_ad0fd3707af2: ['GET', 'Host', 'User-Agent', 'Accept', 'Range'],
    ge11nn040000_4f6f4aad0c1e: ['GET', 'User-Agent', 'Host', 'Connection', 'Accept-Encoding'],
    he11nn040000_4f6f4aad0c1e: ['HEAD', 'User-Agent', 'Host', 'Connection', 'Accept-Encoding'],
    ge11nn050000_e1365771aae9: ['GET', 'Host', 'Date', 'User-Agent', 'X-AV-Physical-Unit-Info', 'X-AV-Client-Info'],
    ge11nn040000_532a1ee47909: ['GET', 'Host', 'User-Agent', 'Connection', 'Accept-Encoding'],
    ge11nn030000_f8649f6808db: ['GET', 'Host', 'Connection', 'User-Agent'],
    po11nn080000_6977d1188c03: ['POST', 'Host', 'User-Agent', 'Content-Length', 'Content-Type', 'SOAPAction', 'Connection', 'Cache-Control', 'Pragma'],
    ge11nn07enus_3e3b55d61660: ['GET', 'Host', 'Connection', 'User-Agent', 'Accept-Encoding', 'Accept-Language: en-US', 'If-None-Match', 'If-Modified-Since'],
  };
  for (const [expected, [method, ...lines]] of Object.entries(http1)) assert.equal(ja4h(req(method, '1.1', ...lines)), expected + ZERO);
});

test('JA4H: two Cookie headers, pairs without "=", 99-header cap', () => {
  assert.equal(ja4h(req('POST', '1.1', 'Cookie: b=2; junk', 'Host', 'cookie: a=1')), 'po11cn010000_' + h12('Host') + '_' + h12('a,b') + '_' + h12('a=1,b=2'));
  assert.equal(ja4h(req('GET', '1.1', ...Array.from({ length: 120 }, (_, i) => 'X-' + i))).slice(6, 8), '99');
});

// SYNs from the same captures (loopback link header removed): IPv4 and IPv6, macOS.
test('JA4T matches FoxIO test data; malformed SYNs give null', () => {
  const v4 = Buffer.from('4500004000004000400600007f0000017f000001ef481f40a296532a00000000b002fffffe34000002043fd8010303060101080a7fefde580000000004020000', 'hex');
  const v6 = Buffer.from('600a45cf002c06400000000000000000000000000000000100000000000000000000000000000001e17a23f09e32883600000000b002ffff0034000002043fc4010303050101080a42f903ad0000000004020000', 'hex');
  assert.equal(ja4t(v4), '65535_2-1-3-1-1-8-4-0-0_16344_6');
  assert.equal(ja4t(v6), '65535_2-1-3-1-1-8-4-0-0_16324_5');
  const bare = Buffer.from(v4.subarray(0, 40));
  bare[32] = 0x50;
  assert.equal(ja4t(bare), '65535_00_00_00');
  const zeroLength = Buffer.from(v4);
  zeroLength[51] = 0;
  assert.equal(ja4t(zeroLength), '65535_2-1-3-1-1_16344_6', 'an option with length 0 ends the list');
  for (const bad of [Buffer.alloc(0), v4.subarray(0, 39), v4.subarray(0, 50), Buffer.concat([Buffer.from([0x60, 0, 0, 0, 0, 0, 17]), v6.subarray(7)])]) assert.equal(ja4t(bad), null);
});

test('JA4T of a real connection (Linux TCP_SAVED_SYN)', { skip: process.platform !== 'linux' && 'Linux only' }, async () => {
  const syn = synReader();
  const seen = [];
  const server = createNetServer(socket => { seen.push(syn.read(socket), syn.read(socket)); socket.end(); });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  syn.save(server);
  await new Promise(resolve => connect(server.address().port, '127.0.0.1').on('close', resolve).resume());
  server.close();
  // Linux over loopback (MTU 65536): MSS 65495, options MSS, SACK permitted, timestamps, NOP, window scale. Read once only.
  assert.match(seen[0], /^\d+_2-4-8-1-3_65495_\d+$/);
  assert.equal(seen[1], null);
});

const body = readFileSync(new URL('./fixtures/edge-identify-body.json', import.meta.url), 'utf8');
// One request written byte for byte, so the expected JA4H is worked out here and not by the code under test.
const fx = name => readFileSync(new URL('./fixtures/' + name, import.meta.url));
function identifyRaw(port, headers, secure) {
  const head = ['POST /identify HTTP/1.1', ...headers, 'Content-Type: application/json', 'Content-Length: ' + Buffer.byteLength(body), 'Connection: close'];
  return new Promise((resolve, reject) => {
    const chunks = [];
    const send = () => socket.write(head.join('\r\n') + '\r\n\r\n' + body); // the server closes (Connection: close)
    const socket = secure ? tlsConnect({ port, host: '127.0.0.1', servername: 'localhost', ca: fx('test-cert.pem') }, send) : connect(port, '127.0.0.1', send);
    socket.on('data', chunk => chunks.push(chunk)).on('error', reject);
    // The answer is chunked: take the JSON object out of it.
    socket.on('close', () => { const text = Buffer.concat(chunks).toString(); try { resolve(JSON.parse(text.slice(text.indexOf('{'), text.lastIndexOf('}') + 1))); } catch (error) { reject(error); } });
  });
}

test('server records JA4H (and JA4T on Linux) only with ja4plus and without a proxy', async () => {
  const sent = ['Host: shop.example', 'User-Agent: test', 'Accept-Language: vi-VN,vi;q=0.9', 'Referer: https://shop.example/cart', 'Cookie: z=1; _fpv=t'];
  const expected = 'po11cr06vivn_' + h12('Host,User-Agent,Accept-Language,Content-Type,Content-Length,Connection') + '_' + h12('_fpv,z') + '_' + h12('_fpv=t,z=1');
  const tls = { key: fx('test-key.pem'), cert: fx('test-cert.pem') };
  for (const [options, ja4hWanted] of [[{ ja4plus: true }, expected], [{ ja4plus: true, tls }, expected], [{}, null], [{ ja4plus: true, trustProxy: 1 }, null]]) {
    const store = openStore(':memory:');
    const app = createServer({ store, tokenSecret: 's', apiKey: 'k', ...options });
    const { port } = await app.listen(0, '127.0.0.1');
    try {
      const event = store.getEvent((await identifyRaw(port, sent, !!options.tls)).requestId);
      assert.equal(event.ja4h, ja4hWanted, Object.keys(options).join());
      if (process.platform === 'linux' && ja4hWanted) assert.match(event.ja4t, /^\d+_2-4-8-1-3_65495_\d+$/);
      else assert.equal(event.ja4t, null);
    } finally { await app.close(); store.close(); }
  }
});
