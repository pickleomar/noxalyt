import { lazy, Suspense, useEffect, useRef, useState } from 'react';
import { api, useResource } from '../api';
import { JsonBlock, Notice, Pill } from '../components';
import { Link, useLocation } from '../router';
import {
  edgeColor, nodeColor, type ConnectedEntity, type GraphCatalog, type GraphEdge,
  type GraphExpandResponse, type GraphNode,
} from '../graph';
import { segment, stamp } from '../types';

const GraphCanvas = lazy(()=>import('../components/GraphCanvas').then(m=>({default:m.GraphCanvas})));

type EntityRow = GraphNode & { degree?: { in: number; out: number; total: number }; search_rank?: number };
type EntitySearchResponse = {
  items: EntityRow[];
  total: number;
  limit: number;
  offset: number;
  scope: string;
  truncated: boolean;
};
type ConnectedResponse = { items: ConnectedEntity[]; total: number; limit: number; scope: string; truncated: boolean };
type EntityDetail = {
  entity: EntityRow;
  relationships: GraphEdge[];
  relationship_total: number;
  truncated: boolean;
};

type GraphState = {
  nodes: GraphNode[];
  edges: GraphEdge[];
  roots: string[];
  truncated: boolean;
  depth: number;
  direction: string;
};

type PropertyRow = { key: string; value: string };

const EMPTY_GRAPH: GraphState = { nodes: [], edges: [], roots: [], truncated: false, depth: 1, direction: 'both' };

function propertiesObject(rows: PropertyRow[]): Record<string, string> {
  const result: Record<string, string> = {};
  for (const row of rows) {
    const key = row.key.trim();
    const value = row.value.trim();
    if (key && value) result[key] = value;
  }
  return result;
}

function queryString(parts: Record<string, string | undefined>, repeated?: Record<string, string[]>) {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(parts)) {
    if (value !== undefined && value !== '') params.set(key, value);
  }
  for (const [key, values] of Object.entries(repeated ?? {})) {
    values.forEach(value => params.append(key, value));
  }
  const encoded = params.toString();
  return encoded ? `?${encoded}` : '';
}

function mergeGraph(current: GraphState, incoming: GraphExpandResponse, roots: string[], depth: number, direction: string, mode: 'replace' | 'merge'): GraphState {
  if (mode === 'replace') {
    return {
      nodes: incoming.nodes,
      edges: incoming.relationships,
      roots: [...new Set(roots)],
      truncated: incoming.truncated,
      depth,
      direction,
    };
  }
  const nodes = new Map(current.nodes.map(node => [node.id, node]));
  incoming.nodes.forEach(node => nodes.set(node.id, node));
  const edges = new Map(current.edges.map(edge => [edge.id, edge]));
  incoming.relationships.forEach(edge => edges.set(edge.id, edge));
  return {
    nodes: [...nodes.values()].sort((a, b) => a.id.localeCompare(b.id)),
    edges: [...edges.values()].sort((a, b) => a.id.localeCompare(b.id)),
    roots: [...new Set([...current.roots, ...roots])],
    truncated: current.truncated || incoming.truncated,
    depth,
    direction,
  };
}

function GraphTableFallback({ graph, selectedNodeId, selectedEdgeId, onSelectNode, onSelectEdge }: {
  graph: GraphState;
  selectedNodeId: string | null;
  selectedEdgeId: string | null;
  onSelectNode: (id: string) => void;
  onSelectEdge: (id: string) => void;
}) {
  const adjacency = new Map<string, { outgoing: GraphEdge[]; incoming: GraphEdge[] }>();
  graph.nodes.forEach(node => adjacency.set(node.id, { outgoing: [], incoming: [] }));
  graph.edges.forEach(edge => {
    adjacency.get(edge.source_id)?.outgoing.push(edge);
    adjacency.get(edge.target_id)?.incoming.push(edge);
  });
  return <div className="graph-fallback">
    <div className="fallback-grid">
      <section>
        <h3>Entities ({graph.nodes.length})</h3>
        <div className="table-scroll">
          <table className="data-table">
            <thead><tr><th>ID</th><th>Type</th><th>Scope</th><th>Name</th><th>Evidence</th></tr></thead>
            <tbody>{graph.nodes.map(node => <tr key={node.id} tabIndex={0} onKeyDown={e=>{if(e.key==="Enter")onSelectNode(node.id)}} className={selectedNodeId === node.id ? 'selected-row' : ''}
              onClick={() => onSelectNode(node.id)}>
              <td className="mono">{node.id}</td>
              <td>{node.type}</td>
              <td>{node.scope}</td>
              <td>{node.name}</td>
              <td>{node.evidence_ids.length}</td>
            </tr>)}</tbody>
          </table>
        </div>
      </section>
      <section>
        <h3>Relationships ({graph.edges.length})</h3>
        <div className="table-scroll">
          <table className="data-table">
            <thead><tr><th>ID</th><th>Type</th><th>Source</th><th>Target</th><th>Evidence</th></tr></thead>
            <tbody>{graph.edges.map(edge => <tr key={edge.id} tabIndex={0} onKeyDown={e=>{if(e.key==="Enter")onSelectEdge(edge.id)}} className={selectedEdgeId === edge.id ? 'selected-row' : ''}
              onClick={() => onSelectEdge(edge.id)}>
              <td className="mono">{edge.id.slice(0, 14)}…</td>
              <td>{edge.type}</td>
              <td>{edge.source.name}</td>
              <td>{edge.target.name}</td>
              <td>{edge.evidence_ids.length}</td>
            </tr>)}</tbody>
          </table>
        </div>
      </section>
    </div>
    <section>
      <h3>Adjacency</h3>
      <ul className="adjacency-list">{graph.nodes.map(node => {
        const links = adjacency.get(node.id);
        if (!links || (!links.outgoing.length && !links.incoming.length)) return null;
        return <li key={node.id}>
          <button className="text-link mono" onClick={() => onSelectNode(node.id)}>{node.id}</button>
          <span className="quiet"> ({node.type})</span>
          <div className="adjacency-edges">
            {links.outgoing.map(edge => <button key={`out-${edge.id}`} className="adjacency-edge" onClick={() => onSelectEdge(edge.id)}>
              → {edge.type} → {edge.target.name} <span className="mono quiet">{edge.id.slice(0, 12)}…</span>
            </button>)}
            {links.incoming.map(edge => <button key={`in-${edge.id}`} className="adjacency-edge" onClick={() => onSelectEdge(edge.id)}>
              ← {edge.type} ← {edge.source.name} <span className="mono quiet">{edge.id.slice(0, 12)}…</span>
            </button>)}
          </div>
        </li>;
      })}</ul>
    </section>
  </div>;
}

export function KnowledgeView() {
  const { search } = useLocation();
  const params = new URLSearchParams(search);
  const initialScopeParam = params.get('scope');
  const initialScope = initialScopeParam && ['all', 'observed', 'reference'].includes(initialScopeParam)
    ? initialScopeParam : 'all';
  const initialQuery = params.get('q') ?? '';
  const initialEntity = params.get('entity');
  const initialRelationship = params.get('relationship');
  const initialDepth = Math.min(3, Math.max(1, Number(params.get('depth') || 1) || 1));

  const [scope, setScope] = useState(initialScope);
  const [query, setQuery] = useState(initialQuery);
  const [entityTypes, setEntityTypes] = useState<string[]>([]);
  const [relationshipTypes, setRelationshipTypes] = useState<string[]>([]);
  const [propertyRows, setPropertyRows] = useState<PropertyRow[]>([{ key: '', value: '' }]);
  const [timeFrom, setTimeFrom] = useState('');
  const [timeTo, setTimeTo] = useState('');
  const [page, setPage] = useState(0);
  const [depth, setDepth] = useState(initialDepth);
  const [direction, setDirection] = useState<'both' | 'out' | 'in'>('both');
  const [viewMode, setViewMode] = useState<'graph' | 'table'>('graph');
  const [engineError, setEngineError] = useState(false);
  const [graph, setGraph] = useState<GraphState>(EMPTY_GRAPH);
  const [graphScope, setGraphScope] = useState(initialScope);
  const [rootSelection, setRootSelection] = useState<string[]>(initialEntity ? [initialEntity] : []);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(initialEntity ?? null);
  const [selectedEdgeId, setSelectedEdgeId] = useState<string | null>(null);
  const [expanding, setExpanding] = useState(false);
  const [error, setError] = useState('');
  const [lastCounts, setLastCounts] = useState<{ nodes: number; relationships: number } | null>(null);
  const autoLoaded = useRef(Boolean(initialEntity || initialRelationship || initialQuery));

  const catalog = useResource<GraphCatalog>(`/knowledge/types?scope=${scope}`);
  const propsObject = propertiesObject(propertyRows);
  const propertyPairs = Object.entries(propsObject).map(([key, value]) => `${key}:${value}`);
  const timeParts = { from: timeFrom.trim() || undefined, to: timeTo.trim() || undefined };
  const searchQuery = queryString({
    q: query, scope, limit: '25', offset: String(page * 25), ...timeParts,
  }, {
    entity_type: entityTypes, property: propertyPairs,
  });
  const results = useResource<EntitySearchResponse>(`/knowledge/entities${searchQuery}`);
  const connectedQuery = queryString({
    scope, limit: '10', ...timeParts,
  }, {
    entity_type: entityTypes, relationship_type: relationshipTypes,
  });
  const connected = useResource<ConnectedResponse>(`/knowledge/connected${connectedQuery}`);
  const detailUrl = selectedNodeId
    ? `/knowledge/entities/${segment(selectedNodeId)}?scope=${graphScope}&relationship_limit=200`
    : null;
  const entityDetail = useResource<EntityDetail>(detailUrl);
  const edgeDetail = useResource<GraphEdge>(
    selectedEdgeId ? `/knowledge/relationships/${segment(selectedEdgeId)}?scope=${graphScope}` : null,
  );

  async function runExpand(
    roots: string[],
    selectedDepth = depth,
    selectedDirection: 'both' | 'out' | 'in' = direction,
    mode: 'replace' | 'merge' = 'replace',
  ): Promise<GraphExpandResponse | null> {
    if (!roots.length) {
      setError('Select at least one entity to explore.');
      return null;
    }
    setExpanding(true);
    setError('');
    try {
      const body: Record<string, unknown> = {
        entity_ids: roots,
        depth: selectedDepth,
        direction: selectedDirection,
        scope,
        max_nodes: 150,
        max_edges: 300,
      };
      if (relationshipTypes.length) body.relationship_types = relationshipTypes;
      if (entityTypes.length) body.entity_types = entityTypes;
      if (Object.keys(propsObject).length) body.entity_properties = propsObject;
      if (timeParts.from) body.from = timeParts.from;
      if (timeParts.to) body.to = timeParts.to;
      const data = await api<GraphExpandResponse>('/knowledge/expand', {
        method: 'POST',
        body: JSON.stringify(body),
      });
      setGraph(current => mergeGraph(current, data, roots, selectedDepth, selectedDirection, mode));
      setGraphScope(data.scope || scope);
      setLastCounts(data.counts);
      setSelectedNodeId(current => {
        if (matchMedia('(max-width:1100px)').matches && !current) return null;
        if (mode === 'merge' && current) return current;
        return data.nodes.some(node => node.id === current) ? current : (roots[0] ?? null);
      });
      setSelectedEdgeId(current => data.relationships.some(edge => edge.id === current) ? current : null);
      return data;
    } catch (err) {
      setError((err as Error).message);
      return null;
    } finally {
      setExpanding(false);
    }
  }

  async function expandOneHop(nodeId: string) {
    setRootSelection(previous => previous.includes(nodeId) ? previous : [...previous, nodeId]);
    await runExpand([nodeId], 1, 'both', 'merge');
  }

  useEffect(() => {
    if (initialEntity) {
      setRootSelection([initialEntity]);
      setSelectedNodeId(initialEntity);
      void runExpand([initialEntity], initialDepth, 'both', 'replace');
    } else if (initialRelationship) {
      void (async () => {
        try {
          const edge = await api<GraphEdge>(
            `/knowledge/relationships/${segment(initialRelationship)}?scope=${scope}`,
          );
          setSelectedEdgeId(edge.id);
          const data = await runExpand([edge.source_id, edge.target_id], 1, 'both', 'replace');
          if (data) setSelectedEdgeId(edge.id);
        } catch (err) {
          setError((err as Error).message);
        }
      })();
    }
    // Deep-link initialization runs once for this mounted URL.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (autoLoaded.current) return;
    const first = connected.data?.items?.[0];
    if (!first) return;
    autoLoaded.current = true;
    setRootSelection([first.id]);
    void runExpand([first.id], 1, 'both', 'replace');
    // Auto-load one connected entity once when the graph opens empty.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [connected.data]);

  function toggleRoot(id: string) {
    setRootSelection(previous => previous.includes(id)
      ? previous.filter(item => item !== id)
      : [...previous, id]);
  }

  function selectNode(id: string | null) {
    setSelectedNodeId(id);
    setSelectedEdgeId(null);
  }

  function selectEdge(id: string | null) {
    setSelectedEdgeId(id);
    setSelectedNodeId(null);
  }

  useEffect(()=>{
    function escape(e:KeyboardEvent){
      if(e.key==='Escape'&&!document.querySelector('dialog[open],.access-panel'))selectNode(null)
    }
    window.addEventListener('keydown',escape);
    return ()=>window.removeEventListener('keydown',escape)
  },[])
  function resetFilters() {
    setQuery('');
    setEntityTypes([]);
    setRelationshipTypes([]);
    setPropertyRows([{ key: '', value: '' }]);
    setTimeFrom('');
    setTimeTo('');
    setPage(0);
  }

  const typeOptions = {
    entity: [...new Set((catalog.data?.entity_types ?? []).map(item => item.type))].sort(),
    relationship: [...new Set((catalog.data?.relationship_types ?? []).map(item => item.type))].sort(),
  };
  const selectedNode = graph.nodes.find(node => node.id === selectedNodeId) ?? entityDetail.data?.entity ?? null;
  const selectedDegree = (selectedNode as EntityRow | null)?.degree;
  const selectedEdge = graph.edges.find(edge => edge.id === selectedEdgeId) ?? edgeDetail.data ?? null;
  const showingFallback = viewMode === 'table' || engineError;

  return <div className="page knowledge-page">
    <header className="page-header">
      <div>
        <h1>Knowledge Graph Explorer</h1>
      </div>
      <div className="inline-actions">
        <Link className="secondary button-link" to={`/graph-intelligence?scope=${scope}`}>Open Graph Intelligence</Link>
      </div>
    </header>

    <div className="explorer-layout">
      <aside className="explorer-sidebar" aria-label="Graph search and filters">
        <section className="panel">
          <div className="panel-heading">
            <h2>Entity search</h2>
            <button className="link-button" onClick={resetFilters}>Reset</button>
          </div>
          <div className="filter-grid">
            <label className="field field-wide">Name or property
              <input type="search" maxLength={200} value={query} placeholder="Name, key, type, or property value"
                onChange={event => { setQuery(event.target.value); setPage(0); }} />
            </label>
            <label className="field">Scope
              <select value={scope} onChange={event => { setScope(event.target.value); setPage(0); }}>
                <option value="all">all</option>
                <option value="observed">observed</option>
                <option value="reference">reference</option>
              </select>
            </label>
            <details className="field-wide"><summary>Time, types & properties</summary><div className="filter-grid">
            <label className="field">Time from (UTC ISO)
              <input value={timeFrom} placeholder="2027-01-01T00:00:00Z"
                onChange={event => { setTimeFrom(event.target.value); setPage(0); }} />
            </label>
            <label className="field">Time to (UTC ISO)
              <input value={timeTo} placeholder="2027-01-02T00:00:00Z"
                onChange={event => { setTimeTo(event.target.value); setPage(0); }} />
            </label>
            <label className="field field-wide">Entity types <span className="quiet">(multi-select)</span>
              <select multiple size={Math.min(5, Math.max(3, typeOptions.entity.length))} value={entityTypes}
                onChange={event => { setEntityTypes(Array.from(event.target.selectedOptions).map(option => option.value)); setPage(0); }}>
                {typeOptions.entity.map(type => <option key={type} value={type}>{type}</option>)}
              </select>
            </label>
            <label className="field field-wide">Relationship types <span className="quiet">(multi-select)</span>
              <select multiple size={Math.min(5, Math.max(3, typeOptions.relationship.length))} value={relationshipTypes}
                onChange={event => { setRelationshipTypes(Array.from(event.target.selectedOptions).map(option => option.value)); setPage(0); }}>
                {typeOptions.relationship.map(type => <option key={type} value={type}>{type}</option>)}
              </select>
            </label>
            <div className="field field-wide">
              <span>Property filters <span className="quiet">(key:value, applied to entities)</span></span>
              {propertyRows.map((row, index) => <div className="property-row" key={index}>
                <input aria-label={`Property key ${index + 1}`} placeholder="key" value={row.key}
                  onChange={event => {
                    const next = [...propertyRows];
                    next[index] = { ...row, key: event.target.value };
                    setPropertyRows(next);
                    setPage(0);
                  }} />
                <input aria-label={`Property value ${index + 1}`} placeholder="value" value={row.value}
                  onChange={event => {
                    const next = [...propertyRows];
                    next[index] = { ...row, value: event.target.value };
                    setPropertyRows(next);
                    setPage(0);
                  }} />
                <button className="icon-button" title="Remove property filter" aria-label="Remove property filter"
                  onClick={() => setPropertyRows(rows => rows.length === 1 ? [{ key: '', value: '' }] : rows.filter((_, i) => i !== index))}>×</button>
              </div>)}
              {propertyRows.length < 4 && <button className="secondary small" onClick={() => setPropertyRows(rows => [...rows, { key: '', value: '' }])}>Add property filter</button>}
            </div>
          </div></details></div>
          {catalog.error && <Notice error>{catalog.error}</Notice>}
          <div className="explorer-toolbar below-filter">
            <label className="field">Depth
              <select value={depth} onChange={event => setDepth(Number(event.target.value) as 1 | 2 | 3)}>
                <option value={1}>1 hop</option>
                <option value={2}>2 hops</option>
                <option value={3}>3 hops</option>
              </select>
            </label>
            <label className="field">Direction
              <select value={direction} onChange={event => setDirection(event.target.value as 'both' | 'out' | 'in')}>
                <option value="both">both</option>
                <option value="out">outgoing</option>
                <option value="in">incoming</option>
              </select>
            </label>
            <button className="primary" disabled={!rootSelection.length || expanding}
              onClick={() => void runExpand(rootSelection, depth, direction, 'replace')}>
              {expanding ? 'Expanding…' : `Explore selected (${rootSelection.length})`}
            </button>
          </div>
          {error && <Notice error>{error}</Notice>}
        </section>

        <section className="panel">
          <div className="panel-heading">
            <h2>Search results</h2>
            {results.data && <span className="count">{results.data.total}</span>}
          </div>
          {results.error ? <Notice error>{results.error}</Notice> : !results.data ? <Notice>Searching graph…</Notice>
            : results.data.items.length === 0 ? <Notice>No entities match the current filters.</Notice>
            : <ul className="entity-result-list">{results.data.items.map(item => <li key={item.id}>
              <input type="checkbox" aria-label={`Select ${item.name} as root`} checked={rootSelection.includes(item.id)}
                onChange={() => toggleRoot(item.id)} />
              <button className={selectedNodeId === item.id ? 'entity-result selected' : 'entity-result'}
                onClick={() => selectNode(item.id)}>
                <span className="entity-result-main">
                  <span className="type-dot" style={{ background: nodeColor(item.type) }} aria-hidden="true" />
                  <strong>{item.name || item.key || item.id}</strong>
                  <Pill>{item.type}</Pill>
                  <Pill>{item.scope}</Pill>
                </span>
                <span className="entity-result-meta">
                  <span className="mono">{item.id}</span>
                  <span>{item.degree?.total ?? 0} relationships</span>
                </span>
              </button>
              <button className="secondary small" disabled={expanding}
                onClick={() => { setRootSelection([item.id]); void runExpand([item.id], depth, direction, 'replace'); }}>
                Explore
              </button>
            </li>)}</ul>}
          {results.data && results.data.total > 25 && <nav className="pagination" aria-label="Entity search pages">
            <button onClick={() => setPage(Math.max(0, page - 1))} disabled={page === 0}>Previous</button>
            <span className="quiet">Page {page + 1} of {Math.max(1, Math.ceil(results.data.total / 25))}</span>
            <button onClick={() => setPage(page + 1)} disabled={(page + 1) * 25 >= results.data.total}>Next</button>
          </nav>}
        </section>

        <section className="panel">
          <div className="panel-heading">
            <h2>Connected-entity discovery</h2>
            {connected.data && <span className="count">{connected.data.total}</span>}
          </div>
          <p className="quiet">Entities ranked by incident relationship degree in the current scope and time window.</p>
          {connected.error ? <Notice error>{connected.error}</Notice> : !connected.data ? <Notice>Computing connected entities…</Notice>
            : connected.data.items.length === 0 ? <Notice>No connected entities match the filters.</Notice>
            : <ul className="connected-list">{connected.data.items.map(item => <li key={item.id}>
              <button className="connected-item" onClick={() => selectNode(item.id)}>
                <span className="entity-result-main">
                  <span className="type-dot" style={{ background: nodeColor(item.type) }} aria-hidden="true" />
                  <strong>{item.name}</strong>
                  <Pill>{item.type}</Pill>
                </span>
                <span className="quiet mono">{item.id}</span>
                <span className="quiet">degree in {item.degree.in} · out {item.degree.out} · total {item.degree.total}</span>
              </button>
              <button className="secondary small" disabled={expanding}
                onClick={() => { setRootSelection([item.id]); void runExpand([item.id], depth, direction, 'replace'); }}>
                Explore
              </button>
            </li>)}</ul>}
          {connected.data?.truncated && <Notice>Snapshot was truncated at the read limit; connected results reflect the bounded snapshot.</Notice>}
        </section>
      </aside>

      <main className="explorer-main" aria-label="Graph canvas">
        <div className="graph-toolbar panel">
          <div className="inline-actions wrap">
            <Pill>{graph.nodes.length} entities</Pill>
            <Pill>{graph.edges.length} relationships</Pill>
            <Pill>scope: {graphScope}</Pill>
            {graph.roots.length > 0 && <span className="quiet">roots: <span className="mono">{graph.roots.join(', ')}</span></span>}
          </div>
          <div className="inline-actions wrap">
            <button className={showingFallback ? 'secondary' : 'primary'} onClick={() => setViewMode('graph')} disabled={engineError && viewMode === 'graph'}>Graph view</button>
            <button className={showingFallback ? 'primary' : 'secondary'} onClick={() => setViewMode('table')}>Table & adjacency</button>
            <button className="secondary" disabled={!graph.roots.length || expanding}
              onClick={() => void runExpand(graph.roots, depth, direction, 'replace')}>Refresh from roots</button>
            <button className="secondary" disabled={!graph.nodes.length} onClick={() => {
              setGraph(EMPTY_GRAPH); setLastCounts(null); setSelectedNodeId(null); setSelectedEdgeId(null);
            }}>Clear graph</button>
          </div>
        </div>
        {(graph.truncated || results.data?.truncated || entityDetail.data?.truncated) && <Notice>
          Bounded graph read reached a node/relationship limit; results may be incomplete. Reduce depth or filters for a narrower view.
        </Notice>}
        {engineError && <Notice error>The interactive canvas could not initialize. Showing the table and adjacency fallback instead.</Notice>}
        {lastCounts && graph.nodes.length > 0 && <p className="quiet graph-summary">Last expansion loaded {lastCounts.nodes} entities and {lastCounts.relationships} relationships; the current merged view shows {graph.nodes.length} entities and {graph.edges.length} relationships.</p>}
        {graph.nodes.length === 0 ? <div className="panel empty-graph">
          <h2>No graph loaded yet</h2>
          <p>Search for an entity, choose a connected entity, or open a real entity ID from Graph Intelligence to expand its neighborhood. Interactive Cytoscape.js rendering includes a table and adjacency fallback.</p>
        </div> : <>
          {viewMode === 'graph' && !engineError && <div className="graph-card panel">
            <Suspense fallback={<Notice>Loading graph engine…</Notice>}><GraphCanvas
              nodes={graph.nodes}
              edges={graph.edges}
              selectedNodeId={selectedNodeId}
              selectedEdgeId={selectedEdgeId}
              onSelectNode={selectNode}
              onSelectEdge={selectEdge}
              onExpandNode={id => void expandOneHop(id)}
              onEngineError={() => { setEngineError(true); setViewMode('table'); }}
            /></Suspense>
            <div className="graph-legend" aria-label="Graph legend">
              {[...new Set(graph.nodes.map(node => node.type))].sort().map(type => <span key={type} className="legend-item">
                <span className="type-dot" style={{ background: nodeColor(type) }} aria-hidden="true" />{type}
              </span>)}
              <span className="legend-item"><span className="legend-line" style={{ background: edgeColor('observed') }} aria-hidden="true" />observed edge</span>
              <span className="legend-item"><span className="legend-line reference" aria-hidden="true" />reference edge</span>
            </div>
          </div>}
          {showingFallback && <div className="panel"><GraphTableFallback graph={graph} selectedNodeId={selectedNodeId}
            selectedEdgeId={selectedEdgeId} onSelectNode={selectNode} onSelectEdge={selectEdge} /></div>}
        </>}
        <details className="graph-help"><summary>Graph controls and provenance</summary>
          <ul>
            <li>Use <strong>Entity search</strong> to combine text, entity type, relationship type, UTC time bounds, and key:value property filters.</li>
            <li>Select one or more roots, then <strong>Explore selected</strong> for a bounded expansion. Double-click a node in Cytoscape.js to merge one additional hop.</li>
            <li><strong>Connected-entity discovery</strong> ranks entities by relationship degree without requiring a text search.</li>
            <li>Every node and relationship exposes stable IDs and provenance; the explorer is read-only and does not execute investigations, approvals, or actions.</li>
          </ul>
        </details>
      </main>

      {(selectedNodeId||selectedEdgeId)&&<aside className="explorer-inspector" aria-label="Entity and relationship inspector">
        <section className="panel inspector-panel">
          <div className="panel-heading">
            <h2>{selectedEdge ? 'Relationship inspector' : 'Entity inspector'}</h2>
            {(selectedNodeId || selectedEdgeId) && <button className="link-button" onClick={() => { setSelectedNodeId(null); setSelectedEdgeId(null); }}>Clear</button>}
          </div>
          {selectedEdge ? <>
            {edgeDetail.error && <Notice error>{edgeDetail.error}</Notice>}
            {edgeDetail.data && <p className="quiet">Loaded from stable relationship ID.</p>}
            <dl className="inspector-meta">
              <dt>Stable relationship ID</dt><dd className="mono">{selectedEdge.id}</dd>
              <dt>Type</dt><dd>{selectedEdge.type}</dd>
              <dt>Scope</dt><dd>{selectedEdge.scope}</dd>
              <dt>Source</dt><dd><button className="text-link mono" onClick={() => selectNode(selectedEdge.source_id)}>{selectedEdge.source_id}</button><div>{selectedEdge.source.name} · {selectedEdge.source.type}</div></dd>
              <dt>Target</dt><dd><button className="text-link mono" onClick={() => selectNode(selectedEdge.target_id)}>{selectedEdge.target_id}</button><div>{selectedEdge.target.name} · {selectedEdge.target.type}</div></dd>
              <dt>Observed at</dt><dd>{stamp(selectedEdge.observed_at)}</dd>
              <dt>First / last seen</dt><dd>{stamp(selectedEdge.first_seen)} / {stamp(selectedEdge.last_seen)}</dd>
              <dt>Case ID</dt><dd>{selectedEdge.case_id || '—'}</dd>
              <dt>Evidence IDs</dt><dd>{selectedEdge.evidence_ids.length ? selectedEdge.evidence_ids.map(id => <code key={id} className="chip mono">{id}</code>) : '—'}</dd>
              <dt>Source refs</dt><dd>{selectedEdge.source_refs.length ? selectedEdge.source_refs.map(ref => <code key={ref} className="chip mono">{ref}</code>) : '—'}</dd>
            </dl>
            <JsonBlock value={selectedEdge.properties} label="Relationship properties" open />
          </> : selectedNodeId ? <>
            {entityDetail.error ? <Notice error>{entityDetail.error}</Notice> : null}
            {!selectedNode && !entityDetail.data && !entityDetail.error && <Notice>Loading entity provenance…</Notice>}
            {selectedNode && <dl className="inspector-meta">
              <dt>Stable entity ID</dt><dd className="mono">{selectedNode.id}</dd>
              <dt>Name / key</dt><dd>{selectedNode.name} <span className="quiet mono">({selectedNode.key})</span></dd>
              <dt>Type / scope</dt><dd><span className="type-dot inline-dot" style={{ background: nodeColor(selectedNode.type) }} aria-hidden="true" />{selectedNode.type} · {selectedNode.scope}</dd>
              {selectedDegree && <><dt>Degree</dt><dd>in {selectedDegree.in} · out {selectedDegree.out} · total {selectedDegree.total}</dd></>}
              <dt>First / last seen</dt><dd>{stamp(selectedNode.first_seen)} / {stamp(selectedNode.last_seen)}</dd>
              <dt>Case IDs</dt><dd>{selectedNode.case_ids.length ? selectedNode.case_ids.map(id => <code key={id} className="chip mono">{id}</code>) : '—'}</dd>
              <dt>Evidence IDs</dt><dd>{selectedNode.evidence_ids.length ? selectedNode.evidence_ids.map(id => <code key={id} className="chip mono">{id}</code>) : '—'}</dd>
              <dt>Source refs</dt><dd>{selectedNode.source_refs.length ? selectedNode.source_refs.map(ref => <code key={ref} className="chip mono">{ref}</code>) : '—'}</dd>
            </dl>}
            {selectedNode && <div className="inline-actions wrap">
              <button className="primary" disabled={expanding} onClick={() => void expandOneHop(selectedNode.id)}>Expand 1 hop (merge)</button>
              <button className="secondary" disabled={expanding} onClick={() => {
                setRootSelection([selectedNode.id]);
                void runExpand([selectedNode.id], depth, direction, 'replace');
              }}>Explore as root</button>
              <Link className="secondary button-link" to={`/graph-intelligence?scope=${scope}`}>Graph Intelligence</Link>
            </div>}
            {entityDetail.data && <div className="inspector-relationships">
              <div className="panel-heading">
                <h3>Incident relationships ({entityDetail.data.relationship_total})</h3>
                {entityDetail.data.truncated && <Pill tone="attention">truncated</Pill>}
              </div>
              <ul className="compact-list">{entityDetail.data.relationships.map(edge => <li key={edge.id}>
                <button className="edge-result" onClick={() => selectEdge(edge.id)}>
                  <span><strong>{edge.type}</strong> · {edge.source.name} → {edge.target.name}</span>
                  <span className="quiet mono">{edge.id}</span>
                  <span className="quiet">{edge.evidence_ids.length} evidence ID(s) · {edge.scope}</span>
                </button>
              </li>)}</ul>
            </div>}
            {selectedNode && <JsonBlock value={selectedNode.properties} label="Entity properties" open />}
          </> : <div>
            <p className="quiet">Select an entity or relationship in the graph, table, search results, or connected list to inspect its stable ID, timestamps, evidence IDs, source references, and redacted properties.</p>
            <div className="inspector-legend">
              <h3>Provenance guardrails</h3>
              <ul>
                <li>Observed entities and relationships must carry evidence IDs.</li>
                <li>Only stable graph IDs and allow-listed properties are returned.</li>
                <li>Filters and expansion are bounded; client-supplied Cypher is never accepted.</li>
              </ul>
            </div>
          </div>}
        </section>
      </aside>}
    </div>
  </div>;
}
