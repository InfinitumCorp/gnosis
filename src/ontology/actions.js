/**
 * @fileoverview Governed Action Types and Agent Bindings for Databricks-style Ontology in Gnosis.
 * Declares Action Types bound to Object Types, parameter validation, RBAC/ABAC policy checks, dry-run, and audit logging.
 */

class OntologyActions {
  /**
   * @param {Object} registry - OntologyRegistry instance
   * @param {Object} [auditLedger] - Optional audit ledger for append-only audit logging
   */
  constructor(registry, auditLedger = null) {
    if (!registry) {
      throw new Error('OntologyActions requires an OntologyRegistry instance');
    }
    this.registry = registry;
    this.auditLedger = auditLedger;
    this.actionTypes = new Map();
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

    // 3. Policy check (RBAC / ABAC)
    if (actionDef.policy) {
      const user = context.user || { roles: [] };
      if (actionDef.policy.roles) {
        const hasRole = actionDef.policy.roles.some(r => user.roles && user.roles.includes(r));
        if (!hasRole) {
          throw new Error(`Policy denied: user lacks required roles [${actionDef.policy.roles.join(', ')}]`);
        }
      }
      if (typeof actionDef.policy.check === 'function') {
        const allowed = actionDef.policy.check(user, instance, params);
        if (!allowed) {
          throw new Error('Policy denied by custom ABAC check');
        }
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

    // 7. Record immutable audit log entry if ledger is available
    if (this.auditLedger && typeof this.auditLedger.sealRecord === 'function') {
      try {
        this.auditLedger.sealRecord({
          type: 'ONTOLOGY_ACTION',
          action: actionName,
          targetType: actionDef.targetObjectType,
          primaryKey: updatedInstance[this.registry.objectTypes.get(actionDef.targetObjectType).primaryKey],
          userId: context.user?.id || 'anonymous',
          timestamp: new Date().toISOString()
        });
      } catch (err) {
        // Log failure should not necessarily block action unless strict
      }
    }

    return {
      dryRun: false,
      action: actionName,
      success: true,
      instance: updatedInstance
    };
  }
}

export { OntologyActions };
