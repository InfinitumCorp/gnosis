import test from 'node:test';
import assert from 'node:assert';
import { OntologyRegistry } from '../src/ontology/registry.js';
import { OntologyActions } from '../src/ontology/actions.js';

test('OntologyActions: dry-run leaves the input instance unmutated', () => {
  const registry = new OntologyRegistry();
  registry.registerObjectType({
    name: 'Claim',
    primaryKey: 'id',
    properties: { id: 'string', text: 'string', verified: 'boolean' }
  });
  const actions = new OntologyActions(registry);
  actions.registerActionType({
    name: 'verify_claim',
    targetObjectType: 'Claim',
    parameters: { verifiedStatus: 'boolean' },
    policy: { roles: ['editor'] },
    handler: (instance, params) => {
      instance.verified = params.verifiedStatus;
      return instance;
    }
  });
  const claim = { id: 'c1', text: 'x', verified: false };
  const res = actions.execute('verify_claim', claim, { verifiedStatus: true }, { user: { roles: ['editor'] }, dryRun: true });
  assert.strictEqual(res.dryRun, true);
  assert.strictEqual(res.newState.verified, true);
  assert.strictEqual(claim.verified, false);
});
