// /api/verify is public: an integration may read payload.grade without looking at `valid`. Contents that
// did not pass the signature check are whatever the sender typed, so they are never handed back.
import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { handle } from '../server.js';
import { issueSeal, encodeSeal } from '../src/seal.js';

const scan = {
  domain: 'example.com',
  scannedAt: new Date().toISOString(),
  overall: { grade: 'D', score: 55 },
  pillars: { self: { grade: 'D' }, enemy: { grade: 'D' } },
  sections: {},
};

async function verifyVia(tokens) {
  const srv = http.createServer(handle);
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  try {
    const out = [];
    for (const t of tokens) out.push(await (await fetch(`http://127.0.0.1:${srv.address().port}/api/verify?seal=${t}`)).json());
    return out;
  } finally { srv.close(); }
}

test('/api/verify returns the payload of a valid seal', async () => {
  const [r] = await verifyVia([encodeSeal(issueSeal(scan))]);
  assert.equal(r.valid, true);
  assert.equal(r.payload.grade, 'D');
});

test('/api/verify never returns the payload of a seal that does not verify', async () => {
  const seal = issueSeal(scan);
  const payload = { ...seal.payload, grade: 'A', score: 100 };
  const forged = [
    { ...seal, payload },                 // changed contents
    { ...seal, payload, kid: 'f'.repeat(16) }, // another key
    { payload },                          // unsigned
  ];
  for (const r of await verifyVia(forged.map(encodeSeal))) {
    assert.equal(r.valid, false);
    assert.ok(r.reason);
    assert.equal(r.payload, null);
  }
});
