/**
 * @fileoverview The Gnosis domain ontology: object types, link types, governed metrics,
 * action types, policies and lineage for Gnosis' knowledge model
 * (Document, Concept, Claim, Source, Question, Answer).
 *
 * GnosisOntology wires the registry, store, lineage graph and governed actions together and is the
 * single place where Gnosis' derived attributes are computed, so every caller (API, agents, CLI)
 * gets the same answer for "how well is this answer cited" and "how confident is it".
 */
import { OntologyRegistry } from './registry.js';
import { OntologyStore } from './store.js';
import { OntologyLineage } from './lineage.js';
import { OntologyActions } from './actions.js';

export const CLAIM_STATUSES = ['unverified', 'supported', 'refuted', 'contested'];

// Weight each cited claim contributes to an answer's confidence (canonical; see computeAnswerConfidence).
export const CLAIM_STATUS_WEIGHT = Object.freeze({ supported: 1, unverified: 0.5, contested: 0.25, refuted: 0 });

const DERIVED = { Claim: ['sourceCount'], Answer: ['citationCoverage', 'confidence'] };

function defineTypes(registry) {
  const tag = (domain, extra = {}) => ({ domain: 'gnosis', layer: domain, ...extra });
  registry.registerObjectType({
    name: 'Document', primaryKey: 'id',
    properties: { id: 'string', title: 'string', uri: 'string', createdAt: 'string', tags: 'array' },
    metadata: tag('source-material', { description: 'A document ingested into Gnosis' })
  });
  registry.registerObjectType({
    name: 'Concept', primaryKey: 'id',
    properties: { id: 'string', name: 'string', definition: 'string', tags: 'array', relatedConceptIds: 'array' },
    actionGoverned: { relatedConceptIds: { action: 'link_concept' } },
    metadata: tag('knowledge', { description: 'A named concept defined by one or more documents' })
  });
  registry.registerObjectType({
    name: 'Claim', primaryKey: 'id',
    properties: {
      id: 'string', text: 'string', status: 'string', contradicts: 'array',
      sourceCount: 'number', verifiedBy: 'string', verifiedAt: 'string', flagReason: 'string'
    },
    // verifiedBy is the reviewer's account id: only reviewers and admins may read it.
    columnPolicies: { verifiedBy: { roles: ['reviewer', 'admin'] } },
    // These fields change only through governed actions, never through ontology_upsert.
    actionGoverned: {
      status: { actions: ['verify_claim', 'flag_contradiction'], default: 'unverified' },
      verifiedBy: { action: 'verify_claim' },
      verifiedAt: { action: 'verify_claim' },
      contradicts: { action: 'flag_contradiction' },
      flagReason: { action: 'flag_contradiction' }
    },
    metadata: tag('knowledge', { description: 'A checkable statement', derived: DERIVED.Claim, statuses: CLAIM_STATUSES })
  });
  registry.registerObjectType({
    name: 'Source', primaryKey: 'id',
    properties: { id: 'string', title: 'string', uri: 'string', kind: 'string', reliability: 'number' },
    metadata: tag('source-material', { description: 'Evidence that can support a claim' })
  });
  registry.registerObjectType({
    name: 'Question', primaryKey: 'id',
    properties: { id: 'string', text: 'string', askedAt: 'string' },
    metadata: tag('interaction', { description: 'A question put to Gnosis' })
  });
  registry.registerObjectType({
    name: 'Answer', primaryKey: 'id',
    properties: { id: 'string', text: 'string', createdAt: 'string', citationCoverage: 'number', confidence: 'number' },
    metadata: tag('interaction', { description: 'An answer to a question, citing claims', derived: DERIVED.Answer })
  });

  registry.registerLinkType({ name: 'supported_by', sourceType: 'Claim', targetType: 'Source', cardinality: 'many-to-many' });
  registry.registerLinkType({ name: 'defines', sourceType: 'Document', targetType: 'Concept', cardinality: 'many-to-many' });
  registry.registerLinkType({ name: 'cites', sourceType: 'Answer', targetType: 'Claim', cardinality: 'many-to-many' });
  registry.registerLinkType({ name: 'related_to', sourceType: 'Concept', targetType: 'Concept', cardinality: 'many-to-many' });
  registry.registerLinkType({ name: 'answers', sourceType: 'Answer', targetType: 'Question', cardinality: 'many-to-one' });

  registry.registerMetric({
    name: 'citation_coverage', targetObjectType: 'Answer', unit: 'ratio',
    canonicalComputation: 'mean over answers of (cited claims with >= 1 supported_by source) / (cited claims); an answer citing nothing scores 0',
    aggregation: { fn: 'avg', property: 'citationCoverage' }
  });
  registry.registerMetric({
    name: 'answer_confidence', targetObjectType: 'Answer', unit: 'ratio',
    canonicalComputation: 'mean over answers of the mean status weight of cited claims (supported 1, unverified 0.5, contested 0.25, refuted 0); an answer citing nothing scores 0',
    aggregation: { fn: 'avg', property: 'confidence' }
  });
  registry.registerMetric({
    name: 'claim_verification_rate', targetObjectType: 'Claim', unit: 'ratio',
    canonicalComputation: "share of claims whose status is 'supported'",
    aggregation: { fn: 'ratio', where: { status: 'supported' } }
  });
}

function defineLineage(lineage) {
  const e = (source, target, transformation, fields = []) => lineage.addEdge({ source, target, transformation, fields });
  e('Document', 'Concept', 'defines link');
  e('Source', 'Claim.sourceCount', 'count of supported_by links', ['sourceCount']);
  e('Claim.sourceCount', 'Answer.citationCoverage', 'share of cited claims with sourceCount >= 1', ['citationCoverage']);
  e('Claim.status', 'Answer.confidence', 'mean status weight of cited claims', ['confidence']);
  e('Answer.citationCoverage', 'Metric:citation_coverage', 'avg', ['citationCoverage']);
  e('Answer.confidence', 'Metric:answer_confidence', 'avg', ['confidence']);
  e('Claim.status', 'Metric:claim_verification_rate', "ratio status = 'supported'", ['status']);
  e('Metric:citation_coverage', 'Consumer:ontology-api', 'served to agents');
  e('Metric:answer_confidence', 'Consumer:ontology-api', 'served to agents');
  e('Metric:claim_verification_rate', 'Consumer:ontology-api', 'served to agents');
}

// Returns side effects per action name: link instances an applied action creates in the store.
function defineActions(actions) {
  actions.registerActionType({
    name: 'verify_claim',
    targetObjectType: 'Claim',
    parameters: { verdict: 'string' },
    policy: { roles: ['reviewer', 'admin'] },
    preCondition: (claim, { verdict }, ctx) => {
      if (verdict !== 'supported' && verdict !== 'refuted') return "verdict must be 'supported' or 'refuted'";
      if (verdict === 'supported' && ctx.store.neighbours('Claim', claim.id, { linkType: 'supported_by', direction: 'out' }).length === 0) {
        return 'a claim needs at least one supported_by source before it can be marked supported';
      }
      return true;
    },
    handler: (claim, { verdict }, ctx) => {
      claim.status = verdict;
      claim.verifiedBy = String(ctx.user.id);
      claim.verifiedAt = (ctx.now || new Date()).toISOString();
      return claim;
    }
  });
  actions.registerActionType({
    name: 'link_concept',
    targetObjectType: 'Concept',
    parameters: { relatedConceptId: 'string' },
    policy: { roles: ['editor', 'reviewer', 'admin'] },
    preCondition: (concept, { relatedConceptId }, ctx) => {
      if (relatedConceptId === concept.id) return 'a concept cannot be related to itself';
      if (!ctx.store.getObject('Concept', relatedConceptId)) return `Concept ${relatedConceptId} does not exist`;
      const linked = ctx.store.neighbours('Concept', concept.id, { linkType: 'related_to' }).some((n) => n.id === relatedConceptId);
      if (linked) return `Concept ${concept.id} is already related to ${relatedConceptId}`;
      return true;
    },
    handler: (concept, { relatedConceptId }) => {
      concept.relatedConceptIds = [...new Set([...(concept.relatedConceptIds || []), relatedConceptId])].sort();
      return concept;
    }
  });
  actions.registerActionType({
    name: 'flag_contradiction',
    targetObjectType: 'Claim',
    parameters: { otherClaimId: 'string', reason: 'string' },
    // ABAC: any signed-in user may flag; anonymous callers may not.
    policy: { check: (user) => typeof user.id === 'string' && user.id.length > 0 },
    preCondition: (claim, { otherClaimId, reason }, ctx) => {
      if (otherClaimId === claim.id) return 'a claim cannot contradict itself';
      if (!ctx.store.getObject('Claim', otherClaimId)) return `Claim ${otherClaimId} does not exist`;
      if (!reason.trim()) return 'reason must not be empty';
      if (reason.length > 1000) return 'reason must be at most 1000 characters';
      return true;
    },
    handler: (claim, { otherClaimId, reason }) => {
      claim.contradicts = [...new Set([...(claim.contradicts || []), otherClaimId])].sort();
      if (claim.status !== 'refuted') claim.status = 'contested'; // never overwrite a reviewer's refutation
      claim.flagReason = reason.trim();
      return claim;
    }
  });
  return new Map([
    ['link_concept', (concept, { relatedConceptId }) => [{ addLink: ['related_to', concept.id, relatedConceptId] }]]
  ]);
}

export class GnosisOntology {
  /**
   * @param {Object} [opts]
   * @param {string|{append: Function}} [opts.auditLedger] - hash-chained audit log path or ledger
   */
  constructor({ auditLedger = null } = {}) {
    this.registry = new OntologyRegistry();
    defineTypes(this.registry);
    this.store = new OntologyStore(this.registry);
    this.lineage = new OntologyLineage(this.registry);
    defineLineage(this.lineage);
    this.actions = new OntologyActions(this.registry, auditLedger);
    this._effects = defineActions(this.actions);
  }

  /** Write an object; derived attributes are recomputed, never taken from the caller. */
  upsert(type, instance) {
    const clean = { ...instance };
    for (const f of DERIVED[type] || []) delete clean[f];
    // status is action-governed; the store applies the 'unverified' default on create.
    if (type === 'Claim' && clean.status !== undefined && !CLAIM_STATUSES.includes(clean.status)) {
      throw new Error(`Claim status must be one of ${CLAIM_STATUSES.join(', ')}`);
    }
    this.store.upsertObject(type, clean);
    this.refreshDerived();
    return this.store.getObject(type, clean[this.registry.objectTypes.get(type).primaryKey]);
  }

  link(linkType, sourceId, targetId) {
    const l = this.store.addLink(linkType, sourceId, targetId);
    this.refreshDerived();
    return l;
  }

  /** Recompute Claim.sourceCount, Answer.citationCoverage and Answer.confidence from links. */
  refreshDerived() {
    const s = this.store;
    for (const claim of s.objects.get('Claim')?.values() || []) {
      claim.sourceCount = s.neighbours('Claim', claim.id, { linkType: 'supported_by', direction: 'out' }).length;
    }
    for (const answer of s.objects.get('Answer')?.values() || []) {
      const cited = s.neighbours('Answer', answer.id, { linkType: 'cites', direction: 'out' }).map((n) => n.object);
      answer.citationCoverage = computeCitationCoverage(cited);
      answer.confidence = computeAnswerConfidence(cited);
    }
  }

  /**
   * Run a governed action on a stored object (load -> validate/policy/pre-condition -> apply -> audit -> persist).
   * With context.dryRun the planned change is returned and nothing is written or audited.
   */
  async runAction(actionName, id, params = {}, context = {}) {
    const def = this.actions.actionTypes.get(actionName);
    if (!def) throw new Error(`Unknown action type: ${actionName}`);
    const current = this.store.getObject(def.targetObjectType, id);
    if (!current) throw new Error(`${def.targetObjectType} ${id} does not exist`);
    const ctx = { ...context, store: this.store };
    const result = await this.actions.perform(actionName, current, params, ctx);
    const effectsFn = this._effects.get(actionName);
    const effects = effectsFn ? effectsFn(current, params, ctx) : [];
    if (result.dryRun) {
      return { dryRun: true, action: actionName, target: { type: def.targetObjectType, id: String(id) },
        before: result.previousState, after: result.newState, plannedLinks: effects.map((e) => e.addLink) };
    }
    this.store.upsertObject(def.targetObjectType, result.instance, { fromAction: true });
    for (const e of effects) if (e.addLink) this.store.addLink(...e.addLink);
    this.refreshDerived();
    return { dryRun: false, action: actionName, target: { type: def.targetObjectType, id: String(id) },
      object: this.store.getObject(def.targetObjectType, id), auditHash: result.auditEntry?.hash ?? null };
  }

  /** Describe the model (types, links, metrics, actions) in a JSON-safe form for agents. */
  describe() {
    const r = this.registry;
    return {
      objectTypes: [...r.objectTypes.values()],
      schemaHistory: Object.fromEntries([...r.objectTypes.keys()].map((n) => [n, r.getSchemaHistory(n)])),
      linkTypes: [...r.linkTypes.values()],
      metrics: [...r.metricDefinitions.values()],
      actions: [...this.actions.actionTypes.values()].map((a) => ({
        name: a.name, targetObjectType: a.targetObjectType, parameters: a.parameters,
        roles: a.policy?.roles || null, abac: typeof a.policy?.check === 'function'
      }))
    };
  }

  async save(file) { return this.store.save(file); }

  async load(file) {
    await this.store.load(file);
    this.refreshDerived();
    return this;
  }
}

/** Share of cited claims that have at least one source; 0 when nothing is cited. */
export function computeCitationCoverage(citedClaims) {
  if (!citedClaims.length) return 0;
  return citedClaims.filter((c) => (c.sourceCount || 0) > 0).length / citedClaims.length;
}

/** Mean status weight of cited claims; 0 when nothing is cited. */
export function computeAnswerConfidence(citedClaims) {
  if (!citedClaims.length) return 0;
  const total = citedClaims.reduce((sum, c) => sum + (CLAIM_STATUS_WEIGHT[c.status] ?? CLAIM_STATUS_WEIGHT.unverified), 0);
  return total / citedClaims.length;
}
