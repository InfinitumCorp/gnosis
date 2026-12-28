# {GNOSIS}™ Ontology

The Gnosis ontology is a Databricks Unity-style semantic layer: it defines **once** what Gnosis'
business objects are, how they connect, how each metric is computed and which changes are allowed.
AI agents and the API read from it instead of guessing where data lives or re-deriving numbers.

Code lives in `src/ontology/`:

| Module | Role |
| --- | --- |
| `registry.js` | `OntologyRegistry`: object types, link types, governed metric definitions, schema validation, version bumps |
| `store.js` | `OntologyStore`: validated object/link writes, indexes, search, traversal, aggregation, JSON persistence |
| `lineage.js` | `OntologyLineage`: object- and field-level lineage edges, upstream lookup, impact analysis |
| `actions.js` | `OntologyActions`: governed action types, parameter validation, RBAC/ABAC policies, pre-conditions, dry run, audit |
| `gnosis.js` | `GnosisOntology`: the Gnosis domain model wired together, and the one place derived attributes are computed |
| `api.js` | MCP-style agent tools, the persisted service behind the HTTP routes, role map parsing |

## 1. Object model

### Object types

An object type has a `name`, a `primaryKey`, typed `properties` (`string`, `number`, `boolean`,
`object`, `array`), a schema `version`, `metadata` (tags, description), optional `columnPolicies`
(column-level read policies, see section 3) and a `deprecated` flag. Writes to a deprecated type are refused.
Registering a type again with the same name bumps its version (`v1 -> v2`) and appends a change record (added, removed and retyped properties, deprecation flips) readable with `registry.getSchemaHistory(name)`; every saved snapshot
records the schema version of each type it was written under. Writes are validated against the schema: the primary key
must be present, property types must match, and properties the type does not declare are rejected
(checked with `Object.hasOwn`, so inherited names such as `__proto__` or `constructor` never pass).

Gnosis object types:

| Type | Key properties | Notes |
| --- | --- | --- |
| `Document` | `title`, `uri`, `createdAt`, `tags` | Source material ingested into Gnosis |
| `Concept` | `name`, `definition`, `tags`, `relatedConceptIds` | Defined by documents |
| `Claim` | `text`, `status`, `contradicts`, `sourceCount`, `verifiedBy`, `verifiedAt`, `flagReason` | `status` is one of `unverified`, `supported`, `refuted`, `contested` (default `unverified`) |
| `Source` | `title`, `uri`, `kind`, `reliability` | Evidence for claims |
| `Question` | `text`, `askedAt` | A question put to Gnosis |
| `Answer` | `text`, `createdAt`, `citationCoverage`, `confidence` | An answer citing claims |

**Derived attributes** (`Claim.sourceCount`, `Answer.citationCoverage`, `Answer.confidence`) are
always recomputed from links by `GnosisOntology.refreshDerived()`. Values sent by callers are dropped.

### Link types

A link type has a `name`, `sourceType`, `targetType` and `cardinality` (`one-to-one`, `one-to-many`,
`many-to-one`, `many-to-many`). The store checks that both ends exist and have the right types,
enforces cardinality, rejects duplicate links and removes links when an object is deleted.

| Link | From -> To | Cardinality |
| --- | --- | --- |
| `supported_by` | Claim -> Source | many-to-many |
| `defines` | Document -> Concept | many-to-many |
| `cites` | Answer -> Claim | many-to-many |
| `related_to` | Concept -> Concept | many-to-many |
| `answers` | Answer -> Question | many-to-one |

### Governed metrics

A metric has a `name`, a `targetObjectType`, a `unit`, a human-readable `canonicalComputation` and a
machine `aggregation` `{ fn, property?, where? }` where `fn` is `count`, `sum`, `avg`, `min`, `max` or
`ratio` (share of objects matching `where`). The registry checks on registration that `sum/avg/min/max`
point at a number property, that `ratio` has a non-empty `where`, and that `where` only names known
properties with JSON-serializable values. Operator objects accept `eq`, `ne`, `gt`, `gte`, `lt`, `lte`
(number or string), `in` (array of primitives), `contains` (string, finite number or boolean) and `exists`
(boolean); an empty operator object or an unknown operator is refused, because it would silently match every
object. Callers can filter and group a metric but can never change its formula.

| Metric | On | Canonical computation |
| --- | --- | --- |
| `citation_coverage` | Answer | Mean over answers of (cited claims with at least one `supported_by` source) / (cited claims); an answer citing nothing scores 0 |
| `answer_confidence` | Answer | Mean over answers of the mean status weight of cited claims: supported 1, unverified 0.5, contested 0.25, refuted 0; an answer citing nothing scores 0 |
| `claim_verification_rate` | Claim | Share of claims whose status is `supported` |

## 2. Lineage and impact analysis

`OntologyLineage` stores edges `{ source, target, transformation, fields, metadata, timestamp }`.
Nodes are free-form names: object types (`Source`), fields (`Claim.status`), metrics
(`Metric:answer_confidence`) and consumers (`Consumer:ontology-api`).

- `getUpstream(node)`: the edges that feed a node.
- `getProvenance(node)`: every edge transitively upstream of a node (also returned as `provenance` by `ontology_lineage`).
- `getImpact(node)`: every edge downstream of a node, found breadth-first and cycle-safe.

Gnosis lineage:

```
Document -> Concept                                  (defines link)
Source -> Claim.sourceCount -> Answer.citationCoverage -> Metric:citation_coverage -> Consumer:ontology-api
Claim.status -> Answer.confidence -> Metric:answer_confidence -> Consumer:ontology-api
Claim.status -> Metric:claim_verification_rate -> Consumer:ontology-api
```

So `getImpact('Claim.status')` reports that changing how claims are verified affects
`Answer.confidence`, both confidence and verification metrics, and the agent API.

## 3. Governed actions and policies

An action type is bound to one object type and declares typed `parameters`, a `policy`, a
`preCondition(instance, params, ctx)` returning `true` or a reason, and a `handler` that returns the
new object. Every run goes through the same steps:

1. The target object is loaded and validated against its schema.
2. Parameters are checked: all present, right types.
3. Policy: `policy.roles` (RBAC, the caller needs one of them) and `policy.check(user, instance, params)` (ABAC).
   Denials are written to the audit log (except during a dry run).
4. The pre-condition is checked.
5. **Dry run** (`dryRun: true`): the handler runs on a copy and `{ before, after, plannedLinks }` is
   returned. Nothing is stored, linked or audited.
6. Otherwise the result is validated again, an audit entry is appended and awaited, then the change and
   any side-effect links are stored and derived attributes are recomputed.

If the audit entry cannot be written, the call fails; a change is never kept without its audit entry.

| Action | On | Parameters | Policy | Pre-conditions / effect |
| --- | --- | --- | --- | --- |
| `verify_claim` | Claim | `verdict` | roles `reviewer`, `admin` | Verdict is `supported` or `refuted`; `supported` needs at least one `supported_by` source. Sets `status`, `verifiedBy`, `verifiedAt` |
| `link_concept` | Concept | `relatedConceptId` | roles `editor`, `reviewer`, `admin` | Other concept exists, is not itself and is not already related. Adds it to `relatedConceptIds` and creates a `related_to` link |
| `flag_contradiction` | Claim | `otherClaimId`, `reason` | ABAC: any signed-in user | Other claim exists and is not itself; reason 1-1000 characters. Adds to `contradicts`, sets `status = contested` and `flagReason` |

Direct writes through the agent surface (`ontology_upsert`, `ontology_link`) need the `editor` or
`admin` role; denied attempts are audited too.

### Action-governed fields

A property an action is responsible for can be declared `actionGoverned` on its object type:
`{ property: 'actionName' | { action | actions: [...], default } }`. The registry rejects unknown
properties, the primary key, an empty action list, or a default whose type does not match the
property. `OntologyStore.upsertObject` then enforces it on every plain write (including
`ontology_upsert`):

- **Create**: the field must be absent (it takes the declared `default`, if any) or equal to the
  default. Any other value is refused (`Property <Type>.<property> is action-governed: ...`).
- **Update**: a changed value is refused; an omitted field keeps its stored value, so a plain
  rewrite of the other properties never wipes an action's result.
- Only the action pipeline (`runAction` -> `upsertObject(..., { fromAction: true })`) may change
  the field.

Gnosis declares: `Claim.status` (`verify_claim`, `flag_contradiction`; default `unverified`),
`Claim.verifiedBy` and `Claim.verifiedAt` (`verify_claim`), `Claim.contradicts` and
`Claim.flagReason` (`flag_contradiction`), and `Concept.relatedConceptIds` (`link_concept`). An
editor can no longer mark a claim supported, or link concepts, by writing the object directly.

### Column-level read policies

An object type can restrict individual properties to some roles:
`columnPolicies: { verifiedBy: { roles: ['reviewer', 'admin'] } }`. The registry rejects policies on
unknown properties, on the primary key, or with an empty role list. `src/ontology/policy.js`
applies them on the agent/API surface:

- **Masking**: callers without a listed role never see the property in `ontology_get`,
  `ontology_search` items, `ontology_neighbours` objects, `ontology_upsert` results or action
  results (`before`/`after` of dry runs, `object` of committed runs). Stored data is not changed.
- **No inference**: filtering (`where`), sorting (`orderBy`) or grouping (`groupBy`) on a hidden
  property, or aggregating a metric whose canonical computation reads one, is refused with 403
  (`Policy denied: column <Type>.<property> ...`).
- `ontology_describe` shows each type's `columnPolicies`, so agents can tell why a property is missing.

Gnosis restricts `Claim.verifiedBy` (the reviewer's account id) to `reviewer` and `admin`.

### Audit log

Actions and direct writes are appended to the repository's existing append-only, hash-chained audit
log (`src/audit.js`, the same file the server uses; verify it with `npm run verify-audit`). Entry
types: `ONTOLOGY_ACTION`, `ONTOLOGY_ACTION_DENIED`, `ONTOLOGY_WRITE`, `ONTOLOGY_LINK`,
`ONTOLOGY_WRITE_DENIED`. Entries hold the action, target type and key, user id, parameter names,
changed field names and SHA-256 digests of the parameters and of the object before and after. They do
not copy object content into the log. Rewriting any line breaks the chain from that line on.

## 4. Query engine and persistence

`OntologyStore` keeps a per-type index and in/out adjacency indexes.

- **Search** `search(type, { where, orderBy, limit, offset })`. `where` is `{ prop: value }` or
  `{ prop: { eq|ne|gt|gte|lt|lte|in|contains|exists: value } }`; `orderBy` takes a property, with a
  `-` prefix for descending; `limit` defaults to 100 (the agent tool caps it at 1000).
- **Neighbours** `neighbours(type, id, { linkType, direction: 'out'|'in'|'both' })`.
- **Paths** `paths(fromType, fromId, toType, toId, { maxDepth, maxPaths, linkTypes })`: breadth-first,
  shortest first, cycle-safe, `maxDepth` at most 6 hops, `maxPaths` at most 50.
- **Aggregation** `aggregate(metric, { groupBy, where })` returns `[{ group, value, count }]`.

Persistence is a JSON file (format `gnosis-ontology-store/1`) written atomically (temp file and
rename, mode 0600). Loading re-validates every object and link against the current registry and is
all-or-nothing: a bad file leaves the store unchanged. The server keeps it at `GNOSIS_ONTOLOGY_FILE`
(default `gnosis-ontology.json`, git-ignored).

## 5. API and agent surface

### HTTP

| Route | Access | Returns |
| --- | --- | --- |
| `GET /api/ontology` | public | The model: object types, link types, metrics, action types (schema only, no data) |
| `GET /api/ontology/tools` | public | The agent tool descriptors |
| `POST /api/ontology/call` | signed-in Cumulus://ID callers | `{ "tool": "<name>", "arguments": { ... } }` -> the tool result |

`POST /api/ontology/call` needs `Content-Type: application/json`, accepts at most 64 KB and refuses
cross-site requests. Errors return `{ "error": "..." }` with status 400 (bad input), 401 (not signed
in), 403 (policy denied or cross-site), 404 (unknown tool or object), 413 (too large), 415 (not JSON)
or 500 (internal text is never returned). Calls run one at a time and every change is saved to disk
before the response; if saving fails the change is dropped and the file on disk stays authoritative.

Roles come from `GNOSIS_ONTOLOGY_ROLES`, e.g. `sub-a:reviewer|editor,sub-b:admin`. Signed-in callers who
are not listed are `viewer`s: they can read and flag contradictions.

### Agent tools (MCP-style)

Each descriptor has `name`, `description`, `annotations.readOnlyHint` and a JSON Schema
`inputSchema`. Type, link, metric and action names are filled in as `enum`s from the live registry, so
agents never guess them. Arguments are checked against the schema before anything runs.

| Tool | Read-only | Does |
| --- | --- | --- |
| `ontology_describe` | yes | The model |
| `ontology_get` | yes | One object by type and key |
| `ontology_search` | yes | Filtered, ordered, paged search |
| `ontology_neighbours` | yes | Directly linked objects |
| `ontology_paths` | yes | Multi-hop link paths (at most 6 hops) |
| `ontology_aggregate` | yes | A governed metric, grouped and filtered |
| `ontology_lineage` | yes | Upstream and downstream (impact) of a lineage node; optional `field` narrows impact to edges carrying that field |
| `ontology_action` | no | Run a governed action; `dryRun: true` returns the plan only |
| `ontology_upsert` | no | Create or replace an object (editor/admin) |
| `ontology_link` | no | Create a typed link (editor/admin) |

Example (dry run, then apply):

```json
{ "tool": "ontology_action", "arguments": { "action": "verify_claim", "id": "claim-1", "params": { "verdict": "supported" }, "dryRun": true } }
```

In-process callers can use `callOntologyTool(onto, name, args, { user: { id, roles } })` from
`src/ontology/api.js` directly.

## 6. Extending the ontology

All Gnosis definitions are in `src/ontology/gnosis.js`:

- **New object type**: add `registry.registerObjectType(...)` in `defineTypes`. If it has derived
  attributes, list them in `DERIVED` and compute them in `refreshDerived()`.
- **New link type**: `registry.registerLinkType(...)` after both object types exist.
- **New metric**: `registry.registerMetric(...)` with both `canonicalComputation` (for people) and
  `aggregation` (for the engine). Add lineage edges from its inputs to `Metric:<name>` and on to its consumers.
- **New action**: `actions.registerActionType(...)` in `defineActions` with parameters, a policy, a
  pre-condition and a handler. Return link side effects from the map at the end of `defineActions`.
- **Restricting a property**: add `columnPolicies: { <property>: { roles: [...] } }` to its type.
- **Changing a type**: re-register it; the version is bumped and `registry.getSchemaHistory(type)` (also
  returned as `schemaHistory` by `ontology_describe`) records the version, time and added, removed or retyped
  properties and deprecation flips. Existing data is re-validated on load,
  so add new properties rather than changing the type of existing ones.

Agent tools, enums and the HTTP routes pick up new definitions automatically. Add tests under
`test/ontology-*.test.js` (`npm test` runs everything in `test/`); `test/ontology-docs.test.js` fails
if this document stops mentioning a registered type, link, metric, action or tool.
