import { useEffect, useRef } from 'react';
import cytoscape from 'cytoscape';
import { edgeColor, nodeColor, type GraphEdge, type GraphNode } from '../graph';

function fitGraph(graph: cytoscape.Core) {
  if (!graph.nodes().length) return;
  graph.fit(graph.nodes(), 44);
  if (graph.zoom() > 1.15) {
    graph.zoom(1.15);
    graph.center(graph.nodes());
  }
}

function arrangeGraph(graph: cytoscape.Core) {
  const nodes = graph.nodes();
  // Count distinct neighbors, since several relationships can share endpoints.
  const hub = nodes.length > 2 && nodes.toArray().find(node => node.neighborhood('node').length === nodes.length - 1);
  if (hub) {
    const leaves = nodes.difference(hub).sort((a, b) =>
      a.data('type').localeCompare(b.data('type')) || a.id().localeCompare(b.id()));
    const aspect = Math.min(1.85, Math.max(1, graph.width() / graph.height()));
    const radius = Math.max(145, 235 / aspect, leaves.length * 21);
    hub.position({ x: 0, y: 0 });
    leaves.forEach((node, i) => {
      const angle = (2 * Math.PI * (i + 0.5)) / leaves.length;
      const y = radius * Math.cos(angle);
      node.position({ x: radius * aspect * Math.sin(angle), y });
      if (y < -1) node.addClass('label-above');
    });
  } else {
    graph.layout({
      name: nodes.length <= 8 ? 'circle' : 'cose',
      radius: Math.max(130, nodes.length * 29),
      nodeDimensionsIncludeLabels: true,
      animate: false,
      fit: false,
      randomize: true,
      nodeRepulsion: 16000,
      idealEdgeLength: 160,
      gravity: 8,
      numIter: 600,
    } as cytoscape.LayoutOptions).run();
  }
  fitGraph(graph);
}

export function GraphCanvas({
  nodes,
  edges,
  selectedNodeId,
  selectedEdgeId,
  onSelectNode,
  onSelectEdge,
  onExpandNode,
  onEngineError,
}: {
  nodes: GraphNode[];
  edges: GraphEdge[];
  selectedNodeId: string | null;
  selectedEdgeId: string | null;
  onSelectNode: (id: string | null) => void;
  onSelectEdge: (id: string | null) => void;
  onExpandNode: (id: string) => void;
  onEngineError: () => void;
}) {
  const container = useRef<HTMLDivElement>(null);
  const cy = useRef<cytoscape.Core | null>(null);
  const callbacks = useRef({ onSelectNode, onSelectEdge, onExpandNode });
  callbacks.current = { onSelectNode, onSelectEdge, onExpandNode };

  useEffect(() => {
    if (!container.current) return;
    try {
      const instance = cytoscape({
        container: container.current,
        elements: [],
        minZoom: 0.04,
        maxZoom: 3,

        style: [
          {
            selector: 'node',
            style: {
              'background-color': 'data(color)',
              'border-color': 'data(borderColor)',
              'border-width': 2,
              width: 30,
              height: 30,
              label: 'data(label)',
              color: '#e7edf5',
              'font-size': 13,
              'min-zoomed-font-size': 8,
              'font-family': getComputedStyle(document.documentElement).fontFamily,
              'text-valign': 'bottom',
              'text-halign': 'center',
              'text-margin-y': 5,
              'text-wrap': 'ellipsis',
              'text-max-width': 154,
              'text-background-color': '#101519',
              'text-background-opacity': 0.78,
              'text-background-padding': '2px',
            },
          },
          {
            selector: 'node.label-above',
            style: { 'text-valign': 'top', 'text-margin-y': -5 },
          },
          {
            selector: 'node[scope = "reference"], node[scope = "document"]',
            style: {
              shape: 'round-rectangle',
              width: 24,
              height: 20,
            },
          },
          {
            selector: 'edge',
            style: {
              width: 1.5,
              'line-color': 'data(color)',
              'target-arrow-color': 'data(color)',
              'target-arrow-shape': 'triangle',
              'arrow-scale': 0.75,
              'curve-style': 'bezier',
              'control-point-step-size': 46,
              opacity: 0.78,
            },
          },
          {
            selector: 'edge.hovered, edge.selected',
            style: {
              'z-index': 10,
              'text-events': 'yes',
              label: 'data(label)',
              color: '#a7b5c8',
              'font-size': 12,
              'text-rotation': 'none',
              'text-background-color': '#101519',
              'text-background-opacity': 1,
              'text-background-padding': '4px',
              opacity: 1,
            },
          },
          {
            selector: '.dim',
            style: { opacity: 0.23 },
          },
          { selector: 'edge.near', style: { 'line-color': '#72e9ed', 'target-arrow-color': '#72e9ed' } },
          {
            selector: 'node.selected',
            style: { 'border-width': 4, 'border-color': '#72e9ed', width: 36, height: 36 },
          },
          {
            selector: 'edge.selected',
            style: { width: 3.2, 'line-color': '#72e9ed', 'target-arrow-color': '#72e9ed' },
          },
        ] as unknown as cytoscape.StylesheetJson,
      });
      instance.on('mouseover', 'edge', event => event.target.addClass('hovered'));
      instance.on('mouseout', 'edge', event => event.target.removeClass('hovered'));
      instance.on('tap', 'node', (event) => callbacks.current.onSelectNode(event.target.id()));
      instance.on('tap', 'edge', (event) => callbacks.current.onSelectEdge(event.target.id()));
      instance.on('tap', (event) => {
        if (event.target === instance) callbacks.current.onSelectNode(null);
      });
      instance.on('dbltap', 'node', (event) => callbacks.current.onExpandNode(event.target.id()));
      cy.current = instance;
    } catch {
      onEngineError();
      return;
    }
    const resize = new ResizeObserver(() => {
      if (!cy.current) return;
      cy.current.resize();
      fitGraph(cy.current);
    });
    resize.observe(container.current);
    return () => {
      resize.disconnect();
      cy.current?.destroy();
      cy.current = null;
    };
    // Only create the graph engine once; callbacks are kept fresh through the ref above.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    const instance = cy.current;
    if (!instance) return;
    const nodeIds = new Set(nodes.map((node) => node.id));
    const elements: cytoscape.ElementDefinition[] = [
      ...nodes.map((node) => ({
        data: {
          id: node.id,
          label: node.name.length > 28 ? `${node.name.slice(0, 26)}…` : node.name,
          type: node.type,
          scope: node.scope,
          color: nodeColor(node.type),
          borderColor: node.scope === 'reference' ? '#34485f' : '#16232f',
        },
      })),
      ...edges
        .filter((edge) => nodeIds.has(edge.source_id) && nodeIds.has(edge.target_id))
        .map((edge) => ({
          data: {
            id: edge.id,
            source: edge.source_id,
            target: edge.target_id,
            label: edge.type.replaceAll('_', ' ').toLowerCase(),
            type: edge.type,
            scope: edge.scope,
            color: edgeColor(edge.scope),
          },
        })),
    ];
    instance.elements().remove();
    instance.add(elements);
    if (nodes.length) arrangeGraph(instance);
  }, [nodes, edges]);

  useEffect(() => {
    const instance = cy.current;
    if (!instance) return;
    instance.elements().removeClass('selected dim near');
    const focus = instance.getElementById(selectedEdgeId || selectedNodeId || '');
    if (focus.length) {
      const nearby = selectedEdgeId ? focus.union(focus.connectedNodes()) : focus.closedNeighborhood();
      instance.elements().difference(nearby).addClass('dim');
      nearby.edges().addClass('near');
    }
    if (selectedNodeId) instance.getElementById(selectedNodeId).addClass('selected');
    if (selectedEdgeId) instance.getElementById(selectedEdgeId).addClass('selected');
  }, [selectedNodeId, selectedEdgeId, nodes, edges]);

  function zoom(scale: number) {
    const graph = cy.current;
    if (graph)
      graph.zoom({ level: graph.zoom() * scale, renderedPosition: { x: graph.width() / 2, y: graph.height() / 2 } });
  }
  return (
    <>
      <div ref={container} className="graph-canvas" role="img" aria-label="Interactive entity relationship graph" />
      <div className="inline-actions canvas-tools">
        <button title="Zoom out" aria-label="Zoom out" onClick={() => zoom(0.8)}>
          −
        </button>
        <button onClick={() => cy.current && fitGraph(cy.current)}>Fit</button>
        <button title="Zoom in" aria-label="Zoom in" onClick={() => zoom(1.25)}>
          +
        </button>
      </div>
    </>
  );
}
