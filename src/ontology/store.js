/**
 * @fileoverview Ontology object store and query engine for Gnosis.
 * Holds typed object instances and link instances governed by an OntologyRegistry, with:
 *  - schema validation on every write, link source/target type checks and cardinality enforcement;
 *  - per-type and adjacency indexes;
 *  - filtered search, neighbour lookup and depth-limited multi-hop path search;
 *  - group-by aggregation over governed metrics (only metrics with a declared aggregation);
 *  - JSON file persistence (atomic write via temp file + rename, mode 0600) and load with re-validation.
 */
import { readFile, writeFile, rename, unlink } from 'node:fs/promises';

const FORMAT = 'gnosis-ontology-store/1';
const OPS = new Set(['eq', 'ne', 'gt', 'gte', 'lt', 'lte', 'in', 'contains', 'exists']);
const MAX_DEPTH_LIMIT = 6;

const key = (type, id) => `${type}:${id}`;
const clone = (v) => JSON.parse(JSON.stringify(v));

function matchOne(actual, cond) {
  if (cond === null || typeof cond !== 'object' || Array.isArray(cond)) return actual === cond;
  for (const [op, expected] of Object.entries(cond)) {
    if (!OPS.has(op)) throw new Error(`Unknown filter operator: ${op}`);
    switch (op) {
      case 'eq': if (actual !== expected) return false; break;
      case 'ne': if (actual === expected) return false; break;
      case 'gt': if (!(typeof actual === typeof expected && actual > expected)) return false; break;
      case 'gte': if (!(typeof actual === typeof expected && actual >= expected)) return false; break;
      case 'lt': if (!(typeof actual === typeof expected && actual < expected)) return false; break;
      case 'lte': if (!(typeof actual === typeof expected && actual <= expected)) return false; break;
      case 'in':
        if (!Array.isArray(expected)) throw new Error("Filter operator 'in' needs an array");
        if (!expected.includes(actual)) return false; break;
      case 'contains':
        if (Array.isArray(actual)) { if (!actual.includes(expected)) return false; }
        else if (typeof actual === 'string' && typeof expected === 'string') {
          if (!actual.toLowerCase().includes(expected.toLowerCase())) return false;
        } else return false;
        break;
      case 'exists': if ((actual !== undefined && actual !== null) !== !!expected) return false; break;
    }
  }
  return true;
}

/** Validate filter operators eagerly so bad filters fail even on empty sets or after an early mismatch. */
function validateConds(where) {
  for (const cond of Object.values(where)) {
    if (Array.isArray(cond)) throw new Error("Filter value must be a primitive or an operator object; use { in: [...] } for a list");
    if (cond === null || typeof cond !== 'object') continue;
    for (const [op, expected] of Object.entries(cond)) {
      if (!OPS.has(op)) throw new Error(`Unknown filter operator: ${op}`);
      if ((op === 'eq' || op === 'ne') && expected !== null && typeof expected === 'object') {
        throw new Error(`Filter operator '${op}' needs a primitive value`);
      }
      if (op === 'in' && !Array.isArray(expected)) throw new Error("Filter operator 'in' needs an array");
      if (op === 'in' && expected.some((v) => v !== null && typeof v === 'object')) {
        throw new Error("Filter operator 'in' needs an array of primitive values");
      }
      if (op === 'exists' && typeof expected !== 'boolean') throw new Error("Filter operator 'exists' needs a boolean");
      if (op === 'contains' && !(typeof expected === 'string' || typeof expected === 'boolean' || (typeof expected === 'number' && Number.isFinite(expected)))) {
        throw new Error("Filter operator 'contains' needs a string, finite number or boolean");
      }
      if (['gt', 'gte', 'lt', 'lte'].includes(op) && !((typeof expected === 'number' && Number.isFinite(expected)) || typeof expected === 'string')) {
        throw new Error(`Filter operator '${op}' needs a finite number or a string`);
      }
    }
  }
}

function matches(obj, where) {
  if (!where) return true;
  if (typeof where !== 'object' || Array.isArray(where)) throw new Error('where must be an object');
  return Object.entries(where).every(([prop, cond]) => matchOne(obj[prop], cond));
}

class OntologyStore {
  /**
   * @param {import('./registry.js').OntologyRegistry} registry
   */
  constructor(registry) {
    if (!registry || !registry.objectTypes) throw new Error('OntologyStore requires an OntologyRegistry instance');
    this.registry = registry;
    this.objects = new Map(); // type -> Map(id -> instance)
    this.links = new Map(); // linkId -> { id, linkType, source, target, createdAt }
    this.out = new Map(); // nodeKey -> Set(linkId)
    this.in = new Map(); // nodeKey -> Set(linkId)
  }

  _pk(type) {
    const def = this.registry.objectTypes.get(type);
    if (!def) throw new Error(`Unknown object type: ${type}`);
    return def.primaryKey;
  }

  _rejectUnknownProps(type, instance) {
    const def = this.registry.objectTypes.get(type);
    const unknown = Object.keys(instance).filter((p) => p !== def.primaryKey && !Object.hasOwn(def.properties, p));
    if (unknown.length) throw new Error(`Validation failed for ${type}: unknown properties ${unknown.join(', ')}`);
  }

  /**
   * Insert or replace an object. Returns a copy of the stored instance.
   * Action-governed fields (typeDef.actionGoverned) are refused when a plain write tries to set or
   * change them: on update an omitted governed field keeps its stored value, on create a missing
   * governed field takes the declared default. Only runAction passes { fromAction: true }.
   */
  upsertObject(type, instance, opts = {}) {
    const def = this.registry.objectTypes.get(type);
    if (!def) throw new Error(`Unknown object type: ${type}`);
    if (def.deprecated) throw new Error(`Object type ${type} is deprecated; writes are refused`);
    this.registry.validateObjectInstance(type, instance);
    this._rejectUnknownProps(type, instance);
    const id = String(instance[def.primaryKey]);
    const existing = this.objects.get(type)?.get(id) || null;
    const stored = clone(instance);
    if (!opts.fromAction) {
      for (const [prop, g] of Object.entries(def.actionGoverned || {})) {
        const hasDefault = Object.hasOwn(g, 'default');
        if (existing) {
          if (stored[prop] === undefined) {
            if (existing[prop] !== undefined) stored[prop] = clone(existing[prop]);
          } else if (JSON.stringify(stored[prop]) !== JSON.stringify(existing[prop])) {
            throw new Error(`Property ${type}.${prop} is action-governed: change it with action ${g.actions.join(' or ')}`);
          }
        } else if (stored[prop] === undefined || stored[prop] === null) {
          if (hasDefault) stored[prop] = clone(g.default);
        } else if (!(hasDefault && JSON.stringify(stored[prop]) === JSON.stringify(g.default))) {
          throw new Error(`Property ${type}.${prop} is action-governed: set it with action ${g.actions.join(' or ')}`);
        }
      }
    }
    if (!this.objects.has(type)) this.objects.set(type, new Map());
    this.objects.get(type).set(id, stored);
    return clone(stored);
  }

  getObject(type, id) {
    this._pk(type);
    const o = this.objects.get(type)?.get(String(id));
    return o ? clone(o) : null;
  }

  /** Delete an object and every link touching it. Returns true if it existed. */
  deleteObject(type, id) {
    const map = this.objects.get(type);
    if (!map || !map.delete(String(id))) return false;
    const k = key(type, String(id));
    for (const linkId of [...(this.out.get(k) || []), ...(this.in.get(k) || [])]) this.removeLink(linkId);
    this.out.delete(k);
    this.in.delete(k);
    return true;
  }

  _linksOf(index, nodeKey, linkType) {
    return [...(index.get(nodeKey) || [])].map((id) => this.links.get(id)).filter((l) => l && l.linkType === linkType);
  }

  /** Create a link instance between two existing objects, enforcing type constraints and cardinality. */
  addLink(linkTypeName, sourceId, targetId) {
    const lt = this.registry.linkTypes.get(linkTypeName);
    if (!lt) throw new Error(`Unknown link type: ${linkTypeName}`);
    const sId = String(sourceId);
    const tId = String(targetId);
    if (!this.objects.get(lt.sourceType)?.has(sId)) throw new Error(`Link ${linkTypeName}: source ${lt.sourceType}:${sId} does not exist`);
    if (!this.objects.get(lt.targetType)?.has(tId)) throw new Error(`Link ${linkTypeName}: target ${lt.targetType}:${tId} does not exist`);
    const sKey = key(lt.sourceType, sId);
    const tKey = key(lt.targetType, tId);
    const outgoing = this._linksOf(this.out, sKey, linkTypeName);
    const incoming = this._linksOf(this.in, tKey, linkTypeName);
    if (outgoing.some((l) => l.target === tKey)) throw new Error(`Link ${linkTypeName} ${sKey} -> ${tKey} already exists`);
    const c = lt.cardinality;
    if ((c === 'one-to-one' || c === 'many-to-one') && outgoing.length) {
      throw new Error(`Cardinality ${c} violated: ${sKey} already has a ${linkTypeName} link`);
    }
    if ((c === 'one-to-one' || c === 'one-to-many') && incoming.length) {
      throw new Error(`Cardinality ${c} violated: ${tKey} already has an incoming ${linkTypeName} link`);
    }
    const link = { id: `${linkTypeName}|${sKey}|${tKey}`, linkType: linkTypeName, source: sKey, target: tKey, createdAt: new Date().toISOString() };
    this._indexLink(link);
    return { ...link };
  }

  _indexLink(link) {
    this.links.set(link.id, link);
    if (!this.out.has(link.source)) this.out.set(link.source, new Set());
    if (!this.in.has(link.target)) this.in.set(link.target, new Set());
    this.out.get(link.source).add(link.id);
    this.in.get(link.target).add(link.id);
  }

  removeLink(linkId) {
    const link = this.links.get(linkId);
    if (!link) return false;
    this.links.delete(linkId);
    this.out.get(link.source)?.delete(linkId);
    this.in.get(link.target)?.delete(linkId);
    return true;
  }

  /**
   * Filtered object search.
   * @param {string} type
   * @param {Object} [opts]
   * @param {Object} [opts.where] - { prop: value | { eq|ne|gt|gte|lt|lte|in|contains|exists: value } }
   * @param {string} [opts.orderBy] - property name, prefix with '-' for descending
   * @param {number} [opts.limit=100]
   * @param {number} [opts.offset=0]
   * @returns {{ total: number, items: Object[] }}
   */
  search(type, { where, orderBy, limit = 100, offset = 0 } = {}) {
    this._pk(type);
    if (where) {
      if (typeof where !== 'object' || Array.isArray(where)) throw new Error('where must be an object');
      const def = this.registry.objectTypes.get(type);
      for (const prop of Object.keys(where)) {
        if (prop !== def.primaryKey && !Object.hasOwn(def.properties, prop)) throw new Error(`Unknown property '${prop}' on ${type}`);
      }
      validateConds(where);
    }
    let items = [...(this.objects.get(type)?.values() || [])].filter((o) => matches(o, where));
    if (orderBy) {
      if (typeof orderBy !== 'string') throw new Error('orderBy must be a property name string');
      const desc = orderBy.startsWith('-');
      const prop = desc ? orderBy.slice(1) : orderBy;
      const odef = this.registry.objectTypes.get(type);
      if (prop !== odef.primaryKey && !Object.hasOwn(odef.properties, prop)) throw new Error(`Unknown property '${prop}' on ${type}`);
      items.sort((a, b) => {
        const x = a[prop]; const y = b[prop];
        if (x === y) return 0;
        if (x === undefined || x === null) return 1;
        if (y === undefined || y === null) return -1;
        return (x < y ? -1 : 1) * (desc ? -1 : 1);
      });
    }
    if (!Number.isInteger(limit) || limit < 0) throw new Error('limit must be a non-negative integer');
    if (!Number.isInteger(offset) || offset < 0) throw new Error('offset must be a non-negative integer');
    const lim = Math.min(limit, 1000);
    const off = offset;
    return { total: items.length, items: items.slice(off, off + lim).map(clone) };
  }

  _nodeObject(nodeKey) {
    const i = nodeKey.indexOf(':');
    const type = nodeKey.slice(0, i);
    const id = nodeKey.slice(i + 1);
    return { type, id, object: this.getObject(type, id) };
  }

  _edges(nodeKey, { linkType, direction = 'both' } = {}) {
    const res = [];
    if (direction === 'out' || direction === 'both') {
      for (const id of this.out.get(nodeKey) || []) {
        const l = this.links.get(id);
        if (l && (!linkType || l.linkType === linkType)) res.push({ link: l, direction: 'out', other: l.target });
      }
    }
    if (direction === 'in' || direction === 'both') {
      for (const id of this.in.get(nodeKey) || []) {
        const l = this.links.get(id);
        if (l && (!linkType || l.linkType === linkType)) res.push({ link: l, direction: 'in', other: l.source });
      }
    }
    return res;
  }

  /** Objects directly linked to (type, id). */
  neighbours(type, id, { linkType, direction = 'both' } = {}) {
    if (!['out', 'in', 'both'].includes(direction)) throw new Error(`Invalid direction: ${direction}`);
    if (linkType !== undefined && !this.registry.linkTypes.has(linkType)) throw new Error(`Unknown link type: ${linkType}`);
    if (!this.getObject(type, id)) throw new Error(`Object ${type}:${id} does not exist`);
    return this._edges(key(type, String(id)), { linkType, direction }).map(({ link, direction: d, other }) => ({
      linkType: link.linkType, direction: d, ...this._nodeObject(other)
    }));
  }

  /**
   * All simple paths (no repeated node) between two objects, following links in either direction,
   * up to maxDepth hops (capped at 6), shortest first, at most maxPaths results (capped at 50).
   */
  paths(fromType, fromId, toType, toId, { maxDepth = 3, maxPaths = 50, linkTypes } = {}) {
    if (!this.getObject(fromType, fromId)) throw new Error(`Object ${fromType}:${fromId} does not exist`);
    if (!this.getObject(toType, toId)) throw new Error(`Object ${toType}:${toId} does not exist`);
    if (!Number.isInteger(maxDepth) || maxDepth < 1) throw new Error('maxDepth must be a positive integer');
    if (!Number.isInteger(maxPaths) || maxPaths < 0) throw new Error('maxPaths must be a non-negative integer');
    if (linkTypes !== undefined && (!Array.isArray(linkTypes) || linkTypes.some((t) => typeof t !== 'string'))) {
      throw new Error('linkTypes must be an array of link type names');
    }
    for (const t of linkTypes || []) if (!this.registry.linkTypes.has(t)) throw new Error(`Unknown link type: ${t}`);
    const depth = Math.min(maxDepth, MAX_DEPTH_LIMIT);
    const cap = Math.min(maxPaths, 50);
    const start = key(fromType, String(fromId));
    const goal = key(toType, String(toId));
    const allowed = linkTypes ? new Set(linkTypes) : null;
    const found = [];
    let frontier = [{ nodes: [start], hops: [] }];
    for (let d = 0; d < depth && frontier.length && found.length < cap; d++) {
      const next = [];
      for (const p of frontier) {
        const last = p.nodes[p.nodes.length - 1];
        for (const { link, direction, other } of this._edges(last)) {
          if (allowed && !allowed.has(link.linkType)) continue;
          if (p.nodes.includes(other)) continue;
          const np = { nodes: [...p.nodes, other], hops: [...p.hops, { linkType: link.linkType, direction }] };
          if (other === goal) { if (found.length < cap) found.push(np); } else next.push(np);
        }
      }
      frontier = next;
    }
    return found.map((p) => ({ length: p.hops.length, nodes: p.nodes, hops: p.hops }));
  }

  /**
   * Group-by aggregation over a governed metric. The metric must declare an aggregation:
   * { fn: 'count'|'sum'|'avg'|'min'|'max'|'ratio', property?, where? }; 'ratio' is the share of
   * objects matching aggregation.where. Callers can narrow with opts.where but cannot change the formula.
   * @returns {Array<{ group: Object, value: number|null, count: number }>}
   */
  aggregate(metricName, { groupBy = [], where } = {}) {
    const m = this.registry.metricDefinitions.get(metricName);
    if (!m) throw new Error(`Unknown metric: ${metricName}`);
    if (!m.aggregation) throw new Error(`Metric ${metricName} has no declared aggregation and cannot be computed`);
    const groupProps = Array.isArray(groupBy) ? groupBy : [groupBy];
    const def = this.registry.objectTypes.get(m.targetObjectType);
    for (const g of groupProps) {
      if (typeof g !== 'string') throw new Error('groupBy must be a property name or an array of property names');
      if (g !== def.primaryKey && !Object.hasOwn(def.properties, g)) throw new Error(`Unknown group-by property '${g}' on ${def.name}`);
    }
    if (where) {
      if (typeof where !== 'object' || Array.isArray(where)) throw new Error('where must be an object');
      for (const prop of Object.keys(where)) {
        if (prop !== def.primaryKey && !Object.hasOwn(def.properties, prop)) throw new Error(`Unknown property '${prop}' on ${def.name}`);
      }
      validateConds(where);
    }
    const all = [...(this.objects.get(m.targetObjectType)?.values() || [])].filter((o) => matches(o, where));
    const groups = new Map();
    for (const o of all) {
      const g = Object.fromEntries(groupProps.map((p) => [p, o[p] ?? null]));
      const k = JSON.stringify(g);
      if (!groups.has(k)) groups.set(k, { group: g, rows: [] });
      groups.get(k).rows.push(o);
    }
    const { fn, property } = m.aggregation;
    const out = [];
    for (const { group, rows } of groups.values()) {
      let value = null;
      if (fn === 'count') value = rows.length;
      else if (fn === 'ratio') value = rows.length ? rows.filter((r) => matches(r, m.aggregation.where)).length / rows.length : null;
      else {
        const nums = rows.map((r) => r[property]).filter((v) => typeof v === 'number' && Number.isFinite(v));
        if (nums.length) {
          if (fn === 'sum') value = nums.reduce((a, b) => a + b, 0);
          else if (fn === 'avg') value = nums.reduce((a, b) => a + b, 0) / nums.length;
          else if (fn === 'min') value = nums.reduce((a, b) => (b < a ? b : a));
          else if (fn === 'max') value = nums.reduce((a, b) => (b > a ? b : a));
        } else if (fn === 'sum') value = 0;
      }
      out.push({ group, value, count: rows.length });
    }
    return out.sort((a, b) => JSON.stringify(a.group).localeCompare(JSON.stringify(b.group)));
  }

  /** Plain JSON snapshot of all objects and links, with the schema versions they were written under. */
  toJSON() {
    const objects = {};
    for (const [type, map] of this.objects) objects[type] = [...map.values()].map(clone);
    const schema = {};
    for (const [name, def] of this.registry.objectTypes) schema[name] = def.version;
    const links = [...this.links.values()].map((l) => ({ ...l }));
    return { format: FORMAT, schema, objects, links };
  }

  /** Replace contents from a snapshot; every object is re-validated and every link re-checked. */
  loadJSON(data) {
    if (!data || data.format !== FORMAT) throw new Error(`Unsupported ontology store format: ${data?.format}`);
    const fresh = new OntologyStore(this.registry);
    if (data.objects != null && (typeof data.objects !== 'object' || Array.isArray(data.objects))) throw new Error('Snapshot objects must be an object keyed by type');
    if (data.links != null && !Array.isArray(data.links)) throw new Error('Snapshot links must be an array');
    for (const [type, list] of Object.entries(data.objects || {})) {
      if (!Array.isArray(list)) throw new Error(`Objects for ${type} must be an array`);
      const def = this.registry.objectTypes.get(type);
      if (!def) throw new Error(`Unknown object type in snapshot: ${type}`);
      for (const o of list) {
        this.registry.validateObjectInstance(type, o);
        fresh._rejectUnknownProps(type, o);
        if (!fresh.objects.has(type)) fresh.objects.set(type, new Map());
        const oid = String(o[def.primaryKey]);
        if (fresh.objects.get(type).has(oid)) throw new Error(`Duplicate ${type} id in snapshot: ${oid}`);
        fresh.objects.get(type).set(oid, clone(o));
      }
    }
    for (const l of data.links || []) {
      if (!l || typeof l !== 'object' || typeof l.linkType !== 'string' || typeof l.source !== 'string' || typeof l.target !== 'string') {
        throw new Error('Snapshot link must have string linkType, source and target');
      }
      const lt = this.registry.linkTypes.get(l.linkType);
      if (!lt) throw new Error(`Unknown link type in snapshot: ${l.linkType}`);
      const s = l.source.slice(lt.sourceType.length + 1);
      const t = l.target.slice(lt.targetType.length + 1);
      if (!l.source.startsWith(`${lt.sourceType}:`) || !l.target.startsWith(`${lt.targetType}:`)) {
        throw new Error(`Link ${l.linkType} ${l.source} -> ${l.target} endpoints do not match link type ${l.linkType}`);
      }
      if (l.createdAt !== undefined && l.createdAt !== null && (typeof l.createdAt !== 'string' || Number.isNaN(Date.parse(l.createdAt)))) {
        throw new Error(`Snapshot link ${l.linkType} ${l.source} -> ${l.target} has an invalid createdAt`);
      }
      const added = fresh.addLink(l.linkType, s, t);
      if (l.createdAt) fresh.links.get(added.id).createdAt = l.createdAt;
    }
    this.objects = fresh.objects;
    this.links = fresh.links;
    this.out = fresh.out;
    this.in = fresh.in;
    return this;
  }

  /** Write the snapshot to disk atomically (temp file, then rename). */
  async save(file) {
    const tmp = `${file}.${process.pid}.${Date.now()}.tmp`;
    try {
      await writeFile(tmp, JSON.stringify(this.toJSON(), null, 2), { mode: 0o600 });
      await rename(tmp, file);
    } catch (e) {
      await unlink(tmp).catch(() => {});
      throw e;
    }
  }

  /** Load a snapshot from disk. A missing file leaves the store empty. */
  async load(file) {
    let text;
    try { text = await readFile(file, 'utf8'); } catch (e) { if (e.code === 'ENOENT') return this; throw e; }
    let data;
    try { data = JSON.parse(text); } catch (e) { throw new Error(`Ontology snapshot ${file} is not valid JSON: ${e.message}`); }
    return this.loadJSON(data);
  }
}

export { OntologyStore, FORMAT as ONTOLOGY_STORE_FORMAT };
