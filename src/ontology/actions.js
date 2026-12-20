/**
 * @fileoverview Governed Action Types and Agent Bindings for Databricks-style Ontology in Gnosis.
 * Declares Action Types bound to Object Types, parameter validation, RBAC/ABAC policy checks, dry-run, and audit logging.
 */

import { createHash } from 'node:crypto';
import { audit } from '../audit.js';
import { canonical } from '../seal.js';

const digest = (value) => createHash('sha256').update(canonical(value ?? null)).digest('hex');

// The audit sink: a file path means the repo's append-only, hash-chained audit log (src/audit.js);
// an object with append(event) -> Promise is used as-is (e.g. a shared ledger).
function toLedger(auditLedger) {
  if (auditLedger === null || auditLedger === undefined) return null;
  if (typeof auditLedger === 'string' && auditLedger.trim()) {
    const file = auditLedger;
    return { append: (event) => audit(file, event) };
  }
  if (typeof auditLedger === 'object' && typeof auditLedger.append === 'function') return auditLedger;
  throw new Error('auditLedger must be an audit log file path or an object with append(event)');
}

class OntologyActions {
  /**
   * @param {Object} registry - OntologyRegistry instance
   * @param {string|{append: Function}} [auditLedger] - Audit log file path (hash-chained, src/audit.js) or a ledger with append(event)
   */
  constructor(registry, auditLedger = null) {
    if (!registry) {
      throw new Error('OntologyActions requires an OntologyRegistry instance');
    }
    this.registry = registry;
    this.auditLedger = toLedger(auditLedger);
    this.actionTypes = new Map();
    this.auditErrors = [];
    this._pending = new Set();
  }

  // Append one event; never throws synchronously. Failures are kept in auditErrors and surface
  // from flush() and perform(), so a missing audit entry is never silent.
  _record(event) {
    if (!this.auditLedger) return null;
    let p;
    try { p = Promise.resolve(this.auditLedger.append(event)); } catch (err) { p = Promise.reject(err); }
    this._pending.add(p);
    p.catch((err) => { this.auditErrors.push(err); }).finally(() => this._pending.delete(p));
    return p;
  }

  /**
   * Append one event to the audit ledger and wait for it (used for direct ontology writes that are not
   * action types). Resolves to the written entry, or null when no ledger is configured; throws on failure.
   */
  async record(event) {
    const p = this._record(event);
    return p ? p : null;
  }

  /** Wait for every audit write issued so far; throws the first audit failure, if any. */
  async flush() {
    await Promise.allSettled([...this._pending]);
    if (this.auditErrors.length) {
      const err = this.auditErrors[0];
      throw new Error(`Ontology audit write failed: ${err && err.message ? err.message : err}`);
    }
  }

  /**
   * Strict execution: like execute(), but waits for the audit entry and fails if it was not written.
   * Dry runs write nothing and return at once.
   */
  async perform(actionName, instance, params = {}, context = {}) {
    let result;
    try {
      result = this.execute(actionName, instance, params, context);
    } catch (err) {
      if (err && err.auditEntry) await err.auditEntry.catch(() => {});
      throw err;
    }
    if (result.audit) {
      try {
        result.auditEntry = await result.audit;
      } catch (err) {
        throw new Error(`Action ${actionName} applied but its audit entry was not written: ${err.message}`);
      }
    }
    return result;
  }

  /**
   * Register an Action Type.
   * @param {Object} def
   * @param {string} def.name - Action name (e.g. "verify_claim")
   * @param {string} def.targetObjectType - Object type this action operates on
   * @param {Object} def.parameters - Parameter schema (name -> type)
   * @param {Function} [def.preCondition] - (instance, params, context) => boolean|string (returns true or error message)
   * @param {Function} [def.handler] - (instance, params, context) => updatedInstance
   * @param {Object} [def.policy] - { roles: ['admin'], check: (user, instance) => boolean }
   */
  registerActionType(def) {
    if (!def || typeof def.name !== 'string' || !def.name.trim()) {
      throw new Error('Action type must have a valid non-empty name');
    }
    if (!def.targetObjectType || !this.registry.objectTypes.has(def.targetObjectType)) {
      throw new Error(`Action ${def.name} requires a registered targetObjectType`);
    }
    if (!def.parameters || typeof def.parameters !== 'object') {
      throw new Error(`Action ${def.name} requires a parameters object schema`);
    }

    const record = {
      name: def.name.trim(),
      targetObjectType: def.targetObjectType,
      parameters: { ...def.parameters },
      preCondition: def.preCondition || (() => true),
      handler: def.handler || ((inst) => inst),
      policy: def.policy || null,
      updatedAt: new Date().toISOString()
    };

    this.actionTypes.set(record.name, record);
    return record;
  }

  /**
   * Execute or simulate an action on an object instance.
   * @param {string} actionName 
   * @param {Object} instance - Current object instance
   * @param {Object} params - Action parameters
   * @param {Object} context - Execution context (e.g. { user: { roles: ['admin'], id: 'u1' }, dryRun: false })
   */
  execute(actionName, instance, params = {}, context = {}) {
    const actionDef = this.actionTypes.get(actionName);
    if (!actionDef) {
      throw new Error(`Unknown action type: ${actionName}`);
    }

    // 1. Validate target object type
    this.registry.validateObjectInstance(actionDef.targetObjectType, instance);

    // 2. Validate parameters against action schema
    const paramErrors = [];
    for (const [pName, expectedType] of Object.entries(actionDef.parameters)) {
      const val = params[pName];
      if (val === undefined || val === null) {
        paramErrors.push(`Missing required parameter '${pName}'`);
      } else if (typeof val !== expectedType && expectedType !== 'any') {
        paramErrors.push(`Parameter '${pName}' expected ${expectedType}, got ${typeof val}`);
      }
    }
    if (paramErrors.length > 0) {
      throw new Error(`Action parameter validation failed: ${paramErrors.join('; ')}`);
    }

    const typeDef = this.registry.objectTypes.get(actionDef.targetObjectType);
    const primaryKey = instance[typeDef.primaryKey];
    const userId = context.user?.id || 'anonymous';

    // 3. Policy check (RBAC / ABAC); denials are audited too (not for dry runs)
    if (actionDef.policy) {
      const user = context.user || { roles: [] };
      let denial = null;
      if (actionDef.policy.roles) {
        const hasRole = actionDef.policy.roles.some(r => user.roles && user.roles.includes(r));
        if (!hasRole) {
          denial = `Policy denied: user lacks required roles [${actionDef.policy.roles.join(', ')}]`;
        }
      }
      if (!denial && typeof actionDef.policy.check === 'function') {
        const allowed = actionDef.policy.check(user, instance, params);
        if (!allowed) {
          denial = 'Policy denied by custom ABAC check';
        }
      }
      if (denial) {
        const err = new Error(denial);
        if (!context.dryRun) {
          const p = this._record({
            type: 'ONTOLOGY_ACTION_DENIED',
            action: actionName,
            targetType: actionDef.targetObjectType,
            primaryKey,
            userId,
            reason: denial
          });
          if (p) err.auditEntry = p;
        }
        throw err;
      }
    }

    // 4. Pre-condition check
    const preResult = actionDef.preCondition(instance, params, context);
    if (preResult !== true) {
      const msg = typeof preResult === 'string' ? preResult : 'Pre-condition check failed';
      throw new Error(`Action pre-condition failed: ${msg}`);
    }

    // 5. Dry-run check
    if (context.dryRun) {
      // Simulate execution without modifying state or writing audit log
      const simulatedInstance = JSON.parse(JSON.stringify(instance));
      const resultInstance = actionDef.handler(simulatedInstance, params, context);
      return {
        dryRun: true,
        action: actionName,
        success: true,
        previousState: instance,
        newState: resultInstance
      };
    }

    // 6. Execute actual handler
    const updatedInstance = actionDef.handler(JSON.parse(JSON.stringify(instance)), params, context);
    this.registry.validateObjectInstance(actionDef.targetObjectType, updatedInstance);

    // 7. Append an entry to the hash-chained audit log. Values are recorded as digests and the
    // changed field names, so the log proves what changed without copying object content into it.
    const changedFields = [...new Set([...Object.keys(instance), ...Object.keys(updatedInstance)])]
      .filter((k) => canonical(instance[k] ?? null) !== canonical(updatedInstance[k] ?? null))
      .sort();
    const auditPromise = this._record({
      type: 'ONTOLOGY_ACTION',
      action: actionName,
      targetType: actionDef.targetObjectType,
      primaryKey: updatedInstance[typeDef.primaryKey],
      userId,
      params: Object.keys(params).sort(),
      paramsDigest: digest(params),
      changedFields,
      beforeDigest: digest(instance),
      afterDigest: digest(updatedInstance)
    });

    const result = {
      dryRun: false,
      action: actionName,
      success: true,
      instance: updatedInstance
    };
    if (auditPromise) result.audit = auditPromise;
    return result;
  }
}

export { OntologyActions };
