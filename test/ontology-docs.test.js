// docs/ONTOLOGY.md must describe every object type, link type, metric, action type and agent tool the
// live Gnosis ontology registers, so the documented model never drifts from the code.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { GnosisOntology } from '../src/ontology/gnosis.js';
import { ontologyToolDescriptors } from '../src/ontology/api.js';

const doc = await readFile(new URL('../docs/ONTOLOGY.md', import.meta.url), 'utf8');
const mentioned = (name) => doc.includes(`\`${name}\``);

test('docs/ONTOLOGY.md names every registered type, link, metric, action and tool', () => {
  const onto = new GnosisOntology();
  const r = onto.registry;
  const groups = {
    'object type': [...r.objectTypes.keys()],
    'link type': [...r.linkTypes.keys()],
    metric: [...r.metricDefinitions.keys()],
    action: [...onto.actions.actionTypes.keys()],
    tool: ontologyToolDescriptors(onto).map((t) => t.name),
  };
  for (const [kind, names] of Object.entries(groups)) {
    assert.ok(names.length > 0, `no ${kind}s registered`);
    for (const n of names) assert.ok(mentioned(n), `docs/ONTOLOGY.md does not mention ${kind} \`${n}\``);
  }
});

test('docs/ONTOLOGY.md documents each action policy role and the HTTP routes', () => {
  const onto = new GnosisOntology();
  for (const a of onto.actions.actionTypes.values()) {
    for (const role of a.policy?.roles || []) assert.ok(mentioned(role), `role \`${role}\` of ${a.name} is not documented`);
  }
  for (const route of ['GET /api/ontology', 'GET /api/ontology/tools', 'POST /api/ontology/call']) {
    assert.ok(doc.includes(route), `route ${route} is not documented`);
  }
  for (const env of ['GNOSIS_ONTOLOGY_FILE', 'GNOSIS_ONTOLOGY_ROLES']) assert.ok(mentioned(env), `${env} is not documented`);
});

test('docs/ONTOLOGY.md documents schema history and every metric filter operator', () => {
  assert.ok(mentioned('schemaHistory'), 'schemaHistory is not documented');
  for (const op of ['eq', 'ne', 'gt', 'gte', 'lt', 'lte', 'in', 'contains', 'exists']) {
    assert.ok(mentioned(op), `filter operator \`${op}\` is not documented`);
  }
});
