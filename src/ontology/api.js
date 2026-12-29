/**
 * @fileoverview Agent and HTTP surface for the Gnosis ontology.
 *
 * Agents get MCP-style tool descriptors (name, description, JSON Schema inputSchema, readOnly hint)
 * and call them through one entry point, callOntologyTool(). The HTTP routes in server.js are thin:
 *   GET  /api/ontology        the model (object/link types, metrics, actions); schema only, no data
 *   GET  /api/ontology/tools  the tool descriptors
 *   POST /api/ontology/call   { "tool": "<name>", "arguments": { ... } }  (signed-in callers only)
 *
 * Reads (search, get, neighbours, paths, aggregate, lineage) need a signed-in caller. Writes
 * (upsert, link) need the editor or admin role and are audited; governed actions keep their own
 * role/attribute policies, pre-conditions, dry-run and hash-chained audit entries. Every change is
 * persisted to the ontology file before the call returns.
 *
 * Column-level read policies (object type columnPolicies) are applied to every result: restricted
 * properties are removed for callers without a permitted role, and filtering, sorting, grouping or
 * aggregating on a restricted property is refused with 403 (it would reveal the hidden value).
 */
import { createHash } from 'node:crypto';
import { GnosisOntology } from './gnosis.js';
import { canonical } from '../seal.js';
import { maskObject, assertReadable, referencedColumns, metricColumns } from './policy.js';

// Link types that may only be created by their governed action, never by a direct ontology_link call.
const ACTION_GOVERNED_LINKS = { related_to: 'link_concept' };

export const MAX_ONTOLOGY_BODY = 64 * 1024;
const WRITE_ROLES = ['editor', 'admin'];
const ID_RE = /^[A-Za-z0-9._:@-]{1,128}$/;

const str = (description) => ({ type: 'string', description });
const where = { type: 'object', description: 'Filter: { property: value } or { property: { eq|ne|gt|gte|lt|lte|in|contains|exists: value } }' };

const TOOLS = [
  { name: 'ontology_describe', readOnly: true, description: 'The ontology model: object types, link types, governed metrics and action types.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false } },
  { name: 'ontology_get', readOnly: true, description: 'One object by type and primary key.',
    inputSchema: { type: 'object', properties: { type: str('Object type'), id: str('Primary key') }, required: ['type', 'id'], additionalProperties: false } },
  { name: 'ontology_search', readOnly: true, description: 'Filtered, ordered, paged search over one object type.',
    inputSchema: { type: 'object', properties: { type: str('Object type'), where, orderBy: str('Property, prefix - for descending'), limit: { type: 'integer', minimum: 0, maximum: 1000 }, offset: { type: 'integer', minimum: 0 } }, required: ['type'], additionalProperties: false } },
  { name: 'ontology_neighbours', readOnly: true, description: 'Objects directly linked to an object.',
    inputSchema: { type: 'object', properties: { type: str('Object type'), id: str('Primary key'), linkType: str('Only this link type'), direction: { type: 'string', enum: ['out', 'in', 'both'] } }, required: ['type', 'id'], additionalProperties: false } },
  { name: 'ontology_paths', readOnly: true, description: 'Link paths between two objects, shortest first, at most maxDepth hops (max 6).',
    inputSchema: { type: 'object', properties: { fromType: str('Start type'), fromId: str('Start key'), toType: str('End type'), toId: str('End key'), maxDepth: { type: 'integer', minimum: 1, maximum: 6 }, maxPaths: { type: 'integer', minimum: 1, maximum: 50 }, linkTypes: { type: 'array', items: { type: 'string' } } }, required: ['fromType', 'fromId', 'toType', 'toId'], additionalProperties: false } },
  { name: 'ontology_aggregate', readOnly: true, description: 'A governed metric, optionally grouped and filtered. The formula is fixed by the metric definition.',
    inputSchema: { type: 'object', properties: { metric: str('Metric name'), groupBy: { type: 'array', items: { type: 'string' } }, where }, required: ['metric'], additionalProperties: false } },
  { name: 'ontology_lineage', readOnly: true, description: 'Upstream sources of a lineage node and everything downstream that depends on it (impact analysis).',
    inputSchema: { type: 'object', properties: { node: str('Lineage node, e.g. Claim.status or Metric:answer_confidence'), field: str('Optional field: limit impact to edges carrying this field') }, required: ['node'], additionalProperties: false } },
  { name: 'ontology_action', readOnly: false, description: 'Run a governed action on an object. With dryRun the planned change is returned and nothing is written.',
    inputSchema: { type: 'object', properties: { action: str('Action type'), id: str('Primary key of the target object'), params: { type: 'object' }, dryRun: { type: 'boolean' } }, required: ['action', 'id'], additionalProperties: false } },
  { name: 'ontology_upsert', readOnly: false, description: 'Create or replace an object (editor or admin). Derived attributes are recomputed, never taken from the caller.',
    inputSchema: { type: 'object', properties: { type: str('Object type'), object: { type: 'object' } }, required: ['type', 'object'], additionalProperties: false } },
  { name: 'ontology_link', readOnly: false, description: 'Create a typed link between two objects (editor or admin).',
    inputSchema: { type: 'object', properties: { linkType: str('Link type'), sourceId: str('Source key'), targetId: str('Target key') }, required: ['linkType', 'sourceId', 'targetId'], additionalProperties: false } },
];

const fail = (status, message) => Object.assign(new Error(message), { status });
const isPlain = (v) => v !== null && typeof v === 'object' && !Array.isArray(v);

/** Tool descriptors for agents; enums are filled from the live registry so agents never guess names. */
export function ontologyToolDescriptors(onto) {
  const r = onto.registry;
  const enums = {
    type: [...r.objectTypes.keys()], linkType: [...r.linkTypes.keys()], metric: [...r.metricDefinitions.keys()],
    action: [...onto.actions.actionTypes.keys()],
  };
  enums.fromType = enums.type; enums.toType = enums.type;
  return TOOLS.map((t) => {
    const props = Object.fromEntries(Object.entries(t.inputSchema.properties).map(([k, v]) => [k, enums[k] ? { ...v, enum: enums[k] } : v]));
    return { name: t.name, description: t.description, annotations: { readOnlyHint: t.readOnly }, inputSchema: { ...t.inputSchema, properties: props } };
  });
}

// Check arguments against the descriptor schema (the subset the descriptors use).
function checkArgs(desc, args) {
  if (!isPlain(args)) throw fail(400, 'arguments must be an object');
  const { properties, required = [] } = desc.inputSchema;
  for (const k of Object.keys(args)) if (!Object.hasOwn(properties, k)) throw fail(400, `Unknown argument '${k}' for ${desc.name}`);
  for (const k of required) if (args[k] === undefined || args[k] === null) throw fail(400, `Missing argument '${k}' for ${desc.name}`);
  for (const [k, v] of Object.entries(args)) {
    const s = properties[k];
    if (v === undefined) continue;
    const ok = s.type === 'string' ? typeof v === 'string' && v.length <= 256
      : s.type === 'integer' ? Number.isInteger(v) && (s.minimum === undefined || v >= s.minimum) && (s.maximum === undefined || v <= s.maximum)
      : s.type === 'boolean' ? typeof v === 'boolean'
      : s.type === 'array' ? Array.isArray(v) && v.length <= 32 && v.every((x) => typeof x === 'string')
      : s.type === 'object' ? isPlain(v) : false;
    if (!ok) throw fail(400, `Argument '${k}' for ${desc.name} must be ${s.type === 'array' ? 'a list of strings' : `a valid ${s.type}`}`);
    if (s.enum && !s.enum.includes(v)) throw fail(400, `Argument '${k}' must be one of: ${s.enum.join(', ')}`);
  }
}

// Map a domain error to an HTTP-style status without changing its message.
function classify(err) {
  if (err.status) return err;
  // Programming errors (TypeError and friends) are not the caller's fault and their text is internal.
  if (!(err instanceof Error) || err.constructor !== Error) return fail(500, 'The ontology request failed unexpectedly.');
  const m = String(err.message || '');
  if (/audit/i.test(m)) return fail(500, 'The ontology audit log could not be written, so the change was refused. Try again.');
  if (/^Policy denied/.test(m)) err.status = 403;
  else if (/does not exist/.test(m)) err.status = 404;
  else err.status = 400;
  return err;
}

const digest = (v) => createHash('sha256').update(canonical(v ?? null)).digest('hex');

/**
 * Run one tool. context.user = { id, roles } (null for anonymous). Returns { result, changed }.
 * Throws errors carrying .status (400 bad input, 401 not signed in, 403 denied, 404 missing).
 */
export async function callOntologyTool(onto, name, args = {}, context = {}) {
  const desc = ontologyToolDescriptors(onto).find((t) => t.name === name);
  if (!desc) throw fail(404, `Unknown tool: ${String(name).slice(0, 64)}`);
  const user = context.user && typeof context.user.id === 'string' && context.user.id ? context.user : null;
  if (!user) throw fail(401, 'Sign in with your Cumulus://ID to use the ontology.');
  checkArgs(desc, args);
  const roles = Array.isArray(user.roles) ? user.roles : [];
  const s = onto.store;
  const reg = onto.registry;
  const mask = (type, obj) => maskObject(reg, type, obj, roles);
  const maskAction = (r) => {
    const t = r.target?.type;
    if (r.dryRun) return { ...r, before: mask(t, r.before), after: mask(t, r.after) };
    return { ...r, object: mask(t, r.object) };
  };
  try {
    switch (name) {
      case 'ontology_describe': return { result: onto.describe(), changed: false };
      case 'ontology_get': {
        const o = s.getObject(args.type, args.id);
        if (!o) throw fail(404, `${args.type} ${args.id} does not exist`);
        return { result: mask(args.type, o), changed: false };
      }
      case 'ontology_search': {
        if (reg.objectTypes.has(args.type)) assertReadable(reg, args.type, referencedColumns(args), roles);
        const r = s.search(args.type, args);
        return { result: { ...r, items: r.items.map((o) => mask(args.type, o)) }, changed: false };
      }
      case 'ontology_neighbours': {
        const r = s.neighbours(args.type, args.id, args);
        return { result: r.map((n) => ({ ...n, object: mask(n.type, n.object) })), changed: false };
      }
      case 'ontology_paths': return { result: s.paths(args.fromType, args.fromId, args.toType, args.toId, args), changed: false };
      case 'ontology_aggregate': {
        const m = reg.metricDefinitions.get(args.metric);
        if (m && reg.objectTypes.has(m.targetObjectType)) {
          assertReadable(reg, m.targetObjectType, [...metricColumns(m), ...referencedColumns({ where: args.where, groupBy: args.groupBy })], roles);
        }
        return { result: s.aggregate(args.metric, args), changed: false };
      }
      case 'ontology_lineage': return { result: { node: args.node, upstream: onto.lineage.getUpstream(args.node), provenance: onto.lineage.getProvenance(args.node), impact: onto.lineage.getImpact(args.node, { field: args.field }) }, changed: false };
      case 'ontology_action': {
        const r = await onto.runAction(args.action, args.id, args.params || {}, { user: { id: user.id, roles }, dryRun: args.dryRun === true });
        return { result: maskAction(r), changed: !r.dryRun };
      }
      case 'ontology_upsert':
      case 'ontology_link': {
        if (!WRITE_ROLES.some((r) => roles.includes(r))) {
          await onto.actions.record({ type: 'ONTOLOGY_WRITE_DENIED', tool: name, userId: user.id, reason: 'role' });
          throw fail(403, `Policy denied: ${name} needs one of the roles [${WRITE_ROLES.join(', ')}]`);
        }
        if (name === 'ontology_upsert') {
          const pk = onto.registry.objectTypes.get(args.type).primaryKey;
          if (typeof args.object[pk] !== 'string' || !ID_RE.test(args.object[pk])) throw fail(400, `${args.type}.${pk} must be 1-128 letters, digits or . _ : @ -`);
          const before = s.getObject(args.type, args.object[pk]);
          let obj;
          try { obj = onto.upsert(args.type, args.object); } catch (e) {
            if (e instanceof Error && /action-governed/.test(e.message)) {
              await onto.actions.record({ type: 'ONTOLOGY_WRITE_DENIED', tool: name, userId: user.id, reason: 'action-governed', targetType: args.type, primaryKey: args.object[pk] });
            }
            throw e;
          }
          await onto.actions.record({ type: 'ONTOLOGY_WRITE', tool: name, targetType: args.type, primaryKey: obj[pk], userId: user.id, created: !before, beforeDigest: digest(before), afterDigest: digest(obj) });
          return { result: mask(args.type, obj), changed: true };
        }
        if (ACTION_GOVERNED_LINKS[args.linkType]) {
          await onto.actions.record({ type: 'ONTOLOGY_WRITE_DENIED', tool: name, userId: user.id, reason: 'action-governed', linkType: args.linkType });
          throw fail(403, `Policy denied: ${args.linkType} links change only through the ${ACTION_GOVERNED_LINKS[args.linkType]} action`);
        }
        const link = onto.link(args.linkType, args.sourceId, args.targetId);
        await onto.actions.record({ type: 'ONTOLOGY_LINK', tool: name, linkType: args.linkType, sourceId: args.sourceId, targetId: args.targetId, userId: user.id });
        return { result: link, changed: true };
      }
    }
  } catch (err) { throw classify(err); }
  throw fail(404, `Unknown tool: ${name}`);
}

/** "sub-a:reviewer|editor, sub-b:admin" -> Map(sub -> roles). Signed-in callers not listed are viewers. */
export function parseRoleMap(text = '') {
  const map = new Map();
  for (const part of String(text).split(',')) {
    const i = part.lastIndexOf(':');
    if (i <= 0) continue;
    const sub = part.slice(0, i).trim();
    const roles = part.slice(i + 1).split('|').map((r) => r.trim()).filter((r) => /^[a-z][a-z0-9_-]{0,31}$/.test(r));
    if (sub && roles.length) map.set(sub, roles);
  }
  return map;
}

/**
 * A persisted ontology behind a queue: calls run one at a time, the file is loaded on first use, and
 * every change is saved (atomically) before the call returns. If saving fails, the in-memory copy is
 * dropped so the next call reloads what is actually on disk.
 */
export function createOntologyService({ file, auditLedger = null, roles = new Map() } = {}) {
  let onto = null;
  let queue = Promise.resolve();
  async function current() {
    if (!onto) {
      const o = new GnosisOntology({ auditLedger });
      if (file) await o.load(file);
      onto = o;
    }
    return onto;
  }
  function run(fn) {
    const p = queue.then(fn, fn);
    queue = p.catch(() => {});
    return p;
  }
  return {
    roles,
    describe: () => run(async () => (await current()).describe()),
    tools: () => run(async () => ontologyToolDescriptors(await current())),
    call: (name, args, profile) => run(async () => {
      const o = await current();
      const user = profile?.sub ? { id: String(profile.sub), roles: roles.get(profile.sub) || ['viewer'] } : null;
      const { result, changed } = await callOntologyTool(o, name, args, { user });
      if (changed && file) {
        try { await o.save(file); } catch {
          onto = null;
          throw fail(500, 'The ontology change could not be saved. Nothing was kept; try again.');
        }
      }
      return result;
    }),
  };
}

/** Read a JSON request body of at most `limit` bytes. Throws status 413/415/400. */
export async function readJsonBody(req, limit = MAX_ONTOLOGY_BODY) {
  const type = String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase();
  if (type !== 'application/json') throw fail(415, 'Send the request body as application/json.');
  const declared = Number(req.headers['content-length']);
  if (Number.isFinite(declared) && declared > limit) throw fail(413, 'Request body too large.');
  const chunks = [];
  let size = 0;
  for await (const c of req) {
    size += c.length;
    if (size > limit) throw fail(413, 'Request body too large.');
    chunks.push(c);
  }
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { throw fail(400, 'Request body is not valid JSON.'); }
}
