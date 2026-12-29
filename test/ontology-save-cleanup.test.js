import test from 'node:test';
import assert from 'node:assert';
import { mkdtemp, readdir, readFile, rm, mkdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { OntologyRegistry } from '../src/ontology/registry.js';
import { OntologyStore } from '../src/ontology/store.js';

function build() {
  const reg = new OntologyRegistry();
  reg.registerObjectType({ name: 'Claim', primaryKey: 'id', properties: { id: 'string', text: 'string' } });
  const store = new OntologyStore(reg);
  store.upsertObject('Claim', { id: 'a', text: 'kept' });
  return store;
}

test('save leaves no temp file after success and replaces the snapshot', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'onto-save-'));
  try {
    const file = join(dir, 'onto.json');
    const store = build();
    await store.save(file);
    store.upsertObject('Claim', { id: 'b', text: 'second' });
    await store.save(file);
    assert.deepStrictEqual(await readdir(dir), ['onto.json']);
    assert.equal(JSON.parse(await readFile(file, 'utf8')).objects.Claim.length, 2);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test('a failed save rejects, keeps the previous snapshot and leaves no temp file', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'onto-save-'));
  try {
    const file = join(dir, 'onto.json');
    const store = build();
    await store.save(file);
    const before = await readFile(file, 'utf8');
    // A directory occupies the target path, so rename fails after the temp file is written.
    const blocked = join(dir, 'blocked.json');
    await mkdir(blocked);
    await assert.rejects(() => store.save(blocked));
    assert.deepStrictEqual((await readdir(dir)).sort(), ['blocked.json', 'onto.json']);
    assert.equal(await readFile(file, 'utf8'), before);
    // Missing parent directory: rejects too.
    await assert.rejects(() => store.save(join(dir, 'nope', 'x.json')));
  } finally { await rm(dir, { recursive: true, force: true }); }
});
