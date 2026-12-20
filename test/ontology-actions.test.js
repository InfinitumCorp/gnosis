import test from 'node:test';
import assert from 'node:assert';
import { OntologyRegistry } from '../src/ontology/registry.js';
import { OntologyActions } from '../src/ontology/actions.js';

test('OntologyActions: validates parameters, policies, pre-conditions, and dry-run', () => {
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
    policy: {
      roles: ['editor', 'admin']
    },
    preCondition: (instance) => {
      if (instance.verified) return 'Claim is already verified';
      return true;
    },
    handler: (instance, params) => {
      instance.verified = params.verifiedStatus;
      return instance;
    }
  });

  const claim = { id: 'c1', text: 'AI is useful', verified: false };

  // Policy denial test
  assert.throws(() => {
    actions.execute('verify_claim', claim, { verifiedStatus: true }, { user: { roles: ['viewer'] }, dryRun: false });
  }, /Policy denied/);

  // Dry run test
  const dryRes = actions.execute('verify_claim', claim, { verifiedStatus: true }, { user: { roles: ['editor'] }, dryRun: true });
  assert.strictEqual(dryRes.dryRun, true);
  assert.strictEqual(dryRes.newState.verified, true);
  assert.strictEqual(claim.verified, false); // Original unchanged

  // Successful execution test
  const execRes = actions.execute('verify_claim', claim, { verifiedStatus: true }, { user: { roles: ['editor'] }, dryRun: false });
  assert.strictEqual(execRes.dryRun, false);
  assert.strictEqual(execRes.instance.verified, true);

  // Pre-condition failure test (already verified)
  assert.throws(() => {
    actions.execute('verify_claim', execRes.instance, { verifiedStatus: true }, { user: { roles: ['editor'] }, dryRun: false });
  }, /Action pre-condition failed/);
});
