/**
 * @fileoverview Column-level read policies for the ontology.
 *
 * An object type may declare columnPolicies: { property: { roles: [...] } }. A restricted property
 * is removed from every object a caller without one of those roles reads (get, search, neighbours,
 * action results), and a caller cannot filter, sort, group or aggregate on it either, because the
 * answer would reveal the hidden value. Unrestricted properties and the primary key are always readable.
 */

const DENIED = 'Policy denied';

/** Properties of `type` the given roles may NOT read. */
export function hiddenColumns(registry, type, roles = []) {
  const def = registry.objectTypes.get(type);
  if (!def || !def.columnPolicies) return [];
  const have = new Set(Array.isArray(roles) ? roles : []);
  return Object.entries(def.columnPolicies)
    .filter(([, p]) => !p.roles.some((r) => have.has(r)))
    .map(([prop]) => prop)
    .sort();
}

/** Copy of obj without the columns the roles may not read. null/undefined pass through. */
export function maskObject(registry, type, obj, roles = []) {
  if (!obj || typeof obj !== 'object') return obj;
  const hidden = hiddenColumns(registry, type, roles);
  if (!hidden.length) return obj;
  const out = { ...obj };
  for (const p of hidden) delete out[p];
  return out;
}

/** Throw a "Policy denied" error if any of props is a column the roles may not read. */
export function assertReadable(registry, type, props, roles = []) {
  const hidden = new Set(hiddenColumns(registry, type, roles));
  const bad = [...new Set(props)].filter((p) => hidden.has(p)).sort();
  if (bad.length) {
    throw new Error(`${DENIED}: column${bad.length > 1 ? 's' : ''} ${bad.map((p) => `${type}.${p}`).join(', ')} need${bad.length > 1 ? '' : 's'} a role that may read ${bad.length > 1 ? 'them' : 'it'}`);
  }
}

/** Properties a search/aggregate request reads: where keys, orderBy, groupBy. */
export function referencedColumns({ where, orderBy, groupBy } = {}) {
  const props = [];
  if (where && typeof where === 'object') props.push(...Object.keys(where));
  if (typeof orderBy === 'string') props.push(orderBy.replace(/^-/, ''));
  else if (orderBy && typeof orderBy === 'object' && typeof orderBy.property === 'string') props.push(orderBy.property);
  if (Array.isArray(groupBy)) props.push(...groupBy);
  else if (typeof groupBy === 'string') props.push(groupBy);
  return props;
}

/** Properties a governed metric's canonical computation reads. */
export function metricColumns(metric) {
  const a = metric?.aggregation || {};
  const props = [];
  if (typeof a.property === 'string') props.push(a.property);
  if (a.where && typeof a.where === 'object') props.push(...Object.keys(a.where));
  return props;
}
