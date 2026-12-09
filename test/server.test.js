import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { handle, allow, _sizesForTests } from '../server.js';

function rawRequest(port, text) {
  return new Promise((resolve, reject) => {
    const c = net.connect(port, '127.0.0.1', () => c.write(text));
    let buf = '';
    c.on('data', (d) => { buf += d; });
    c.on('end', () => resolve(buf));
    c.on('error', reject);
  });
}

test('a malformed absolute-form request URL gets 400 instead of crashing the server', async () => {
  const srv = http.createServer(handle);
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  try {
    const out = await rawRequest(srv.address().port, 'GET http://[bad HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n');
    assert.match(out.split('\r\n')[0], /^HTTP\/1\.1 400/);
  } finally { srv.close(); }
});

test('rate-limit memory stays bounded and expired clients are swept', () => {
  const t0 = 1e12;
  for (let i = 0; i < 10050; i++) allow(`flood-${i}`, 12, t0);
  assert.ok(_sizesForTests().hits <= 10000);
  allow('late', 12, t0 + 3600001 + 60000);
  assert.equal(_sizesForTests().hits, 1);
});
