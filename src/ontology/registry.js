/**
 * @fileoverview Databricks Unity-style Ontology Registry for Gnosis
 * Implements typed Object Types, Link Types, Metric Definitions, schema validation, and versioning.
 */

class OntologyRegistry {
  constructor() {
    this.objectTypes = new Map();
    this.linkTypes = new Map();
    this.metricDefinitions = new Map();
    /** @type {Map<string, Array<object>>} per object type: one entry per registration (version, time, what changed) */
    this.schemaHistory = new Map();
  }

  /** Recorded schema changes for an object type, oldest first (copies). */
  getSchemaHistory(typeName) {
    return (this.schemaHistory.get(typeName) || []).map((e) => JSON.parse(JSON.stringify(e)));
  }

  /**
   * Register or update an Object Type.
   * @param {Object} def
   * @param {string} def.name - Unique name of the object type (e.g. "Document")
   * @param {string} def.primaryKey - Property name acting as primary key
   * @param {Object} def.properties - Map of property names to types/definitions
   * @param {number} [def.version=1] - Schema version
   * @param {Object} [def.metadata={}] - Tags and metadata
   * @param {boolean} [def.deprecated=false] - Deprecation flag
   * @param {Object} [def.columnPolicies] - Column-level read policies: { property: { roles: [...] } }
   * @param {Object} [def.actionGoverned] - Fields only an ontology action may change: { property: 'actionName' | { action | actions: [...], default } }
   */
  registerObjectType(def) {
    if (!def || typeof def.name !== 'string' || !def.name.trim()) {
      throw new Error('Object type must have a valid non-empty name');
    }
    if (!def.primaryKey || typeof def.primaryKey !== 'string') {
      throw new Error(`Object type ${def.name} must specify a primaryKey string`);
    }
    if (!def.properties || typeof def.properties !== 'object') {
      throw new Error(`Object type ${def.name} must specify a properties object`);
    }

    if (Array.isArray(def.properties) || !Object.hasOwn(def.properties, def.primaryKey)) {
      throw new Error(`Object type ${def.name}: primaryKey '${def.primaryKey}' must be one of its properties`);
    }

    const propertyTypes = ['string', 'number', 'boolean', 'object', 'array'];
    for (const [prop, type] of Object.entries(def.properties)) {
      if (!propertyTypes.includes(type)) {
        throw new Error(`Object type ${def.name}: property '${prop}' has unsupported type '${String(type)}'; expected one of ${propertyTypes.join(', ')}`);
      }
    }

    if (def.properties[def.primaryKey] !== 'string' && def.properties[def.primaryKey] !== 'number') {
      throw new Error(`Object type ${def.name}: primaryKey '${def.primaryKey}' must be of type string or number, got '${def.properties[def.primaryKey]}'`);
    }

    const columnPolicies = {};
    if (def.columnPolicies !== undefined) {
      if (!def.columnPolicies || typeof def.columnPolicies !== 'object' || Array.isArray(def.columnPolicies)) {
        throw new Error(`Object type ${def.name}: columnPolicies must be an object`);
      }
      for (const [prop, p] of Object.entries(def.columnPolicies)) {
        if (!Object.hasOwn(def.properties, prop)) throw new Error(`Object type ${def.name}: column policy for unknown property '${prop}'`);
        if (prop === def.primaryKey) throw new Error(`Object type ${def.name}: the primary key '${prop}' cannot be restricted`);
        const roles = p && Array.isArray(p.roles) ? p.roles : null;
        if (!roles || !roles.length || !roles.every((r) => typeof r === 'string' && r.trim())) {
          throw new Error(`Object type ${def.name}: column policy for '${prop}' needs a non-empty roles array`);
        }
        columnPolicies[prop] = { roles: [...new Set(roles.map((r) => r.trim()))] };
      }
    }

    const actionGoverned = {};
    if (def.actionGoverned !== undefined) {
      if (!def.actionGoverned || typeof def.actionGoverned !== 'object' || Array.isArray(def.actionGoverned)) {
        throw new Error(`Object type ${def.name}: actionGoverned must be an object`);
      }
      for (const [prop, spec] of Object.entries(def.actionGoverned)) {
        if (!Object.hasOwn(def.properties, prop)) throw new Error(`Object type ${def.name}: action-governed field for unknown property '${prop}'`);
        if (prop === def.primaryKey) throw new Error(`Object type ${def.name}: the primary key '${prop}' cannot be action-governed`);
        const specObj = spec && typeof spec === 'object' ? spec : { action: spec };
        const rawActions = Array.isArray(specObj.actions) ? specObj.actions : [specObj.action];
        if (!rawActions.length || !rawActions.every((a) => typeof a === 'string' && a.trim())) {
          throw new Error(`Object type ${def.name}: action-governed field '${prop}' needs an action name`);
        }
        const entry = { actions: [...new Set(rawActions.map((a) => a.trim()))] };
        if (Object.hasOwn(specObj, 'default')) {
          const expected = def.properties[prop];
          const dflt = specObj.default;
          if (dflt !== null && typeof dflt !== expected) throw new Error(`Object type ${def.name}: default for '${prop}' must be a ${expected}`);
          entry.default = dflt;
        }
        actionGoverned[prop] = entry;
      }
    }

    const existing = this.objectTypes.get(def.name.trim());
    const version = existing ? existing.version + 1 : (def.version || 1);

    const record = {
      name: def.name.trim(),
      primaryKey: def.primaryKey,
      properties: { ...def.properties },
      version,
      metadata: { ...(def.metadata || {}) },
      deprecated: !!def.deprecated,
      columnPolicies,
      actionGoverned,
      updatedAt: new Date().toISOString()
    };

    const prev = existing || null;
    const prevProps = prev ? prev.properties : {};
    const change = {
      version,
      at: record.updatedAt,
      kind: prev ? 'updated' : 'created',
      addedProperties: Object.keys(record.properties).filter((k) => !Object.hasOwn(prevProps, k)),
      removedProperties: Object.keys(prevProps).filter((k) => !Object.hasOwn(record.properties, k)),
      retypedProperties: Object.keys(record.properties).filter((k) => Object.hasOwn(prevProps, k) && prevProps[k] !== record.properties[k]),
      deprecationChanged: prev ? prev.deprecated !== record.deprecated : record.deprecated
    };
    const hist = this.schemaHistory.get(record.name) || [];
    hist.push(change);
    this.schemaHistory.set(record.name, hist);
    this.objectTypes.set(record.name, record);
    return record;
  }

  /**
   * Register or update a Link Type.
   * @param {Object} def
   * @param {string} def.name - Link type name (e.g. "supported_by")
   * @param {string} def.sourceType - Source Object Type name
   * @param {string} def.targetType - Target Object Type name
   * @param {string} [def.cardinality="many-to-many"] - "one-to-one", "one-to-many", "many-to-one", "many-to-many"
   * @param {Object} [def.metadata={}]
   */
  registerLinkType(def) {
    if (!def || typeof def.name !== 'string' || !def.name.trim()) {
      throw new Error('Link type must have a valid non-empty name');
    }
    if (!def.sourceType || !this.objectTypes.has(def.sourceType)) {
      throw new Error(`Link type ${def.name} requires a registered sourceType, got: ${def.sourceType}`);
    }
    if (!def.targetType || !this.objectTypes.has(def.targetType)) {
      throw new Error(`Link type ${def.name} requires a registered targetType, got: ${def.targetType}`);
    }

    const validCardinalities = ['one-to-one', 'one-to-many', 'many-to-one', 'many-to-many'];
    const cardinality = def.cardinality || 'many-to-many';
    if (!validCardinalities.includes(cardinality)) {
      throw new Error(`Invalid cardinality: ${cardinality}`);
    }

    const record = {
      name: def.name.trim(),
      sourceType: def.sourceType,
      targetType: def.targetType,
      cardinality,
      metadata: { ...(def.metadata || {}) },
      updatedAt: new Date().toISOString()
    };

    this.linkTypes.set(record.name, record);
    return record;
  }

  /**
   * Register or update a governed Metric Definition.
   * @param {Object} def
   * @param {string} def.name - Metric name (e.g. "citation_coverage")
   * @param {string} def.targetObjectType - Object type this metric applies to
   * @param {string} def.canonicalComputation - Description or formula of calculation
   * @param {string} [def.unit=""] - Unit of measure
   * @param {Object} [def.metadata={}]
   */
  registerMetric(def) {
    if (!def || typeof def.name !== 'string' || !def.name.trim()) {
      throw new Error('Metric must have a valid non-empty name');
    }
    if (!def.targetObjectType || !this.objectTypes.has(def.targetObjectType)) {
      throw new Error(`Metric ${def.name} requires a registered targetObjectType`);
    }
    if (!def.canonicalComputation || typeof def.canonicalComputation !== 'string') {
      throw new Error(`Metric ${def.name} requires a canonicalComputation string`);
    }

    let aggregation = null;
    if (def.aggregation !== undefined) {
      const a = def.aggregation;
      const fns = ['count', 'sum', 'avg', 'min', 'max', 'ratio'];
      if (!a || typeof a !== 'object' || !fns.includes(a.fn)) {
        throw new Error(`Metric ${def.name} aggregation.fn must be one of ${fns.join(', ')}`);
      }
      const props = this.objectTypes.get(def.targetObjectType).properties;
      if (['sum', 'avg', 'min', 'max'].includes(a.fn)) {
        if (!a.property || props[a.property] !== 'number') {
          throw new Error(`Metric ${def.name} aggregation ${a.fn} needs a number property of ${def.targetObjectType}`);
        }
      }
      if ((a.fn === 'count' || a.fn === 'ratio') && a.property !== undefined) {
        throw new Error(`Metric ${def.name} aggregation ${a.fn} does not support property; only sum/avg/min/max use it`);
      }
      if (a.fn !== 'ratio' && a.where !== undefined) {
        throw new Error(`Metric ${def.name} aggregation ${a.fn} does not support where; only ratio uses it`);
      }
      if (a.fn === 'ratio' && (!a.where || typeof a.where !== 'object' || Array.isArray(a.where))) {
        throw new Error(`Metric ${def.name} aggregation ratio needs a where object`);
      }
      if (a.fn === 'ratio' && Object.keys(a.where).length === 0) {
        throw new Error(`Metric ${def.name} aggregation ratio where object is empty and would match every object`);
      }
      if (a.fn === 'ratio') {
        const pk = this.objectTypes.get(def.targetObjectType).primaryKey;
        const ops = ['eq', 'ne', 'gt', 'gte', 'lt', 'lte', 'in', 'contains', 'exists'];
        // The where clause is JSON-cloned below: undefined/function/symbol values would be dropped and NaN/Infinity
        // turned into null, silently changing what the ratio matches. Only JSON-stable scalars are accepted.
        const jsonScalar = (v) => v === null || typeof v === 'string' || typeof v === 'boolean' || (typeof v === 'number' && Number.isFinite(v));
        for (const [prop, cond] of Object.entries(a.where)) {
          if (prop !== pk && !Object.hasOwn(props, prop)) {
            throw new Error(`Metric ${def.name} aggregation where references unknown property '${prop}' on ${def.targetObjectType}`);
          }
          if (Array.isArray(cond)) throw new Error(`Metric ${def.name} aggregation where value for '${prop}' must be a primitive or an operator object; use { in: [...] } for a list`);
          if (cond !== null && typeof cond !== 'object' && !jsonScalar(cond)) {
            throw new Error(`Metric ${def.name} aggregation where value for '${prop}' must be a JSON-serializable primitive`);
          }
          if (cond === null || typeof cond !== 'object') continue;
          if (Object.keys(cond).length === 0) throw new Error(`Metric ${def.name} aggregation where operator object for '${prop}' is empty and would match every object`);
          for (const [op, expected] of Object.entries(cond)) {
            if (!ops.includes(op)) throw new Error(`Metric ${def.name} aggregation where uses unknown filter operator: ${op}`);
            if ((op === 'eq' || op === 'ne') && !jsonScalar(expected)) throw new Error(`Metric ${def.name} aggregation where operator '${op}' needs a primitive value`);
            if (op === 'in' && !Array.isArray(expected)) throw new Error(`Metric ${def.name} aggregation where operator 'in' needs an array`);
            if (op === 'in' && !expected.every(jsonScalar)) throw new Error(`Metric ${def.name} aggregation where operator 'in' needs an array of primitive values`);
            if (op === 'exists' && typeof expected !== 'boolean') throw new Error(`Metric ${def.name} aggregation where operator 'exists' needs a boolean`);
            if (op === 'contains' && !(typeof expected === 'string' || typeof expected === 'boolean' || (typeof expected === 'number' && Number.isFinite(expected)))) {
              throw new Error(`Metric ${def.name} aggregation where operator 'contains' needs a string, finite number or boolean`);
            }
            if (['gt', 'gte', 'lt', 'lte'].includes(op) && !((typeof expected === 'number' && Number.isFinite(expected)) || typeof expected === 'string')) {
              throw new Error(`Metric ${def.name} aggregation where operator '${op}' needs a finite number or a string`);
            }
          }
        }
      }
      aggregation = JSON.parse(JSON.stringify({ fn: a.fn, property: a.property, where: a.where }));
    }

    const record = {
      name: def.name.trim(),
      targetObjectType: def.targetObjectType,
      canonicalComputation: def.canonicalComputation,
      aggregation,
      unit: def.unit || '',
      metadata: { ...(def.metadata || {}) },
      updatedAt: new Date().toISOString()
    };

    this.metricDefinitions.set(record.name, record);
    return record;
  }

  /**
   * Validate an object instance against its Object Type schema.
   * @param {string} typeName 
   * @param {Object} instance 
   */
  validateObjectInstance(typeName, instance) {
    const typeDef = this.objectTypes.get(typeName);
    if (!typeDef) {
      throw new Error(`Unknown object type: ${typeName}`);
    }
    if (!instance || typeof instance !== 'object' || Array.isArray(instance)) {
      throw new Error('Object instance must be an object');
    }

    const pk = typeDef.primaryKey;
    if (instance[pk] === undefined || instance[pk] === null || instance[pk] === '') {
      throw new Error(`Missing primary key value for field '${pk}' in type '${typeName}'`);
    }

    const errors = [];
    for (const [propName, expectedType] of Object.entries(typeDef.properties)) {
      const val = instance[propName];
      if (val !== undefined && val !== null) {
        let actual = typeof val;
        if (expectedType === 'array' && !Array.isArray(val)) {
          errors.push(`Property '${propName}' expected array, got ${actual}`);
        } else if (expectedType === 'number' && actual === 'number' && !Number.isFinite(val)) {
          errors.push(`Property '${propName}' must be a finite number`);
        } else if (expectedType === 'object' && (actual !== 'object' || Array.isArray(val))) {
          errors.push(`Property '${propName}' expected object, got ${Array.isArray(val) ? 'array' : actual}`);
        } else if (expectedType !== 'array' && expectedType !== 'object' && actual !== expectedType) {
          errors.push(`Property '${propName}' expected ${expectedType}, got ${actual}`);
        }
      }
    }

    if (errors.length > 0) {
      throw new Error(`Validation failed for ${typeName}: ${errors.join('; ')}`);
    }

    return true;
  }
}

export { OntologyRegistry };
