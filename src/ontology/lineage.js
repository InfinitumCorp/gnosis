/**
 * @fileoverview Lineage and Provenance Graph for Databricks-style Ontology in Gnosis.
 * Tracks object-level and field/column-level lineage edges, audit timestamps, and impact analysis.
 */

function LineageCopy(e) {
  return { ...e, fields: [...e.fields], metadata: { ...e.metadata } };
}

class OntologyLineage {
  /**
   * @param {Object} [registry] - OntologyRegistry instance
   */
  constructor(registry = null) {
    this.registry = registry;
    this.edges = []; // Array of lineage edge objects
  }

  /**
   * Add a lineage edge.
   * @param {Object} edge
   * @param {string} edge.source - Upstream source (e.g. "Source:crt.sh" or "Document:doc-1")
   * @param {string} edge.target - Downstream target (e.g. "Claim:claim-1" or "Metric:citation_coverage")
   * @param {string} [edge.transformation="direct"] - Transformation description
   * @param {Array<string>} [edge.fields=[]] - Specific field/column names involved
   * @param {Object} [edge.metadata={}]
   */
  addEdge(edge) {
    if (!edge || typeof edge.source !== 'string' || !edge.source.trim()) {
      throw new Error('Lineage edge must have a valid non-empty source');
    }
    if (!edge.target || typeof edge.target !== 'string' || !edge.target.trim()) {
      throw new Error('Lineage edge must have a valid non-empty target');
    }

    const record = {
      source: edge.source.trim(),
      target: edge.target.trim(),
      transformation: edge.transformation || 'direct',
      fields: Array.isArray(edge.fields) ? [...edge.fields] : [],
      metadata: { ...(edge.metadata || {}) },
      timestamp: new Date().toISOString()
    };

    this.edges.push(record);
    return LineageCopy(record);
  }

  /**
   * Get all upstream sources for a given node (what feeds into this node).
   * @param {string} nodeName 
   * @returns {Array<Object>}
   */
  getUpstream(nodeName) {
    if (typeof nodeName !== 'string' || !nodeName.trim()) return [];
    nodeName = nodeName.trim();
    return this.edges.filter(e => e.target === nodeName).map(LineageCopy);
  }

  /**
   * Impact analysis: given an object/field, list everything downstream that depends on it.
   * Recursively traverses downstream edges.
   * @param {string} startNode 
   * @param {Object} [opts]
   * @param {string} [opts.field] - Field-level impact: from startNode only follow edges that
   *   carry this field (or declare no fields, meaning the whole object). Downstream hops are unrestricted.
   * @returns {Array<Object>} List of affected downstream edges and nodes
   */
  getImpact(startNode, opts = {}) {
    if (typeof startNode !== 'string' || !startNode.trim()) return [];
    startNode = startNode.trim();
    const visited = new Set();
    const queue = [startNode];
    const impactedEdges = [];
    const field = opts && typeof opts.field === 'string' && opts.field.trim() ? opts.field.trim() : null;

    while (queue.length > 0) {
      const current = queue.shift();
      if (visited.has(current)) continue;
      visited.add(current);

      let downstream = this.edges.filter(e => e.source === current);
      if (field && current === startNode) {
        downstream = downstream.filter(e => e.fields.length === 0 || e.fields.includes(field));
      }
      for (const edge of downstream) {
        impactedEdges.push(edge);
        if (!visited.has(edge.target)) {
          queue.push(edge.target);
        }
      }
    }

    return impactedEdges.map(LineageCopy);
  }

  /**
   * Full provenance: every edge transitively upstream of a node (cycle-safe, each edge once).
   * @param {string} node
   * @returns {Array<Object>}
   */
  getProvenance(node) {
    if (typeof node !== 'string' || !node.trim()) return [];
    const visited = new Set();
    const queue = [node.trim()];
    const out = [];
    while (queue.length > 0) {
      const current = queue.shift();
      if (visited.has(current)) continue;
      visited.add(current);
      for (const edge of this.edges.filter(e => e.target === current)) {
        out.push(edge);
        if (!visited.has(edge.source)) queue.push(edge.source);
      }
    }
    return out.map(LineageCopy);
  }
}

export { OntologyLineage };
