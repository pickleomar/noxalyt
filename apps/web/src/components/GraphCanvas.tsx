import { useEffect, useRef } from 'react';
import cytoscape from 'cytoscape';
import { edgeColor, nodeColor, type GraphEdge, type GraphNode } from '../graph';

export function GraphCanvas({
  nodes, edges, selectedNodeId, selectedEdgeId, onSelectNode, onSelectEdge, onExpandNode, onEngineError,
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
        minZoom: 0.2,
        maxZoom: 3,
        wheelSensitivity: 0.25,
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
              'font-size': 10,
              'font-family': 'Inter, system-ui, sans-serif',
              'text-valign': 'bottom',
              'text-halign': 'center',
              'text-margin-y': 5,
              'text-wrap': 'wrap',
              'text-max-width': 120,
              'text-background-color': '#0c1119',
              'text-background-opacity': 0.78,
              'text-background-padding': '2px',
            },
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
              label: 'data(label)',
              color: '#a7b5c8',
              'font-size': 8,
              'text-rotation': 'autorotate',
              'text-background-color': '#0c1119',
              'text-background-opacity': 0.72,
              'text-background-padding': '1px',
              opacity: 0.92,
            },
          },
          {
            selector: 'node.selected',
            style: { 'border-width': 4, 'border-color': '#f1d29a', width: 36, height: 36 },
          },
          {
            selector: 'edge.selected',
            style: { width: 3.2, 'line-color': '#f1d29a', 'target-arrow-color': '#f1d29a' },
          },
        ] as unknown as cytoscape.StylesheetJson,
      });
      instance.on('tap', 'node', event => callbacks.current.onSelectNode(event.target.id()));
      instance.on('tap', 'edge', event => callbacks.current.onSelectEdge(event.target.id()));
      instance.on('tap', event => {
        if (event.target === instance) callbacks.current.onSelectNode(null);
      });
      instance.on('dbltap', 'node', event => callbacks.current.onExpandNode(event.target.id()));
      cy.current = instance;
    } catch {
      onEngineError();
      return;
    }
    const resize = new ResizeObserver(() => {
      if (!cy.current) return;
      cy.current.resize();
      cy.current.fit(undefined, 30);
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
    const nodeIds = new Set(nodes.map(node => node.id));
    const elements: cytoscape.ElementDefinition[] = [
      ...nodes.map(node => ({
        data: {
          id: node.id,
          label: node.name.length > 28 ? `${node.name.slice(0, 26)}…` : node.name,
          type: node.type,
          scope: node.scope,
          color: nodeColor(node.type),
          borderColor: node.scope === 'reference' ? '#34485f' : '#16232f',
        },
      })),
      ...edges.filter(edge => nodeIds.has(edge.source_id) && nodeIds.has(edge.target_id)).map(edge => ({
        data: {
          id: edge.id,
          source: edge.source_id,
          target: edge.target_id,
          label: `${edge.type.replaceAll('_', ' ').toLowerCase()} · ${edge.scope}`,
          type: edge.type,
          scope: edge.scope,
          color: edgeColor(edge.scope),
        },
      })),
    ];
    instance.elements().remove();
    instance.add(elements);
    if (elements.length) {
      const layout = instance.layout({
        name: 'cose',
        animate: false,
        fit: true,
        padding: 34,
        randomize: true,
        nodeRepulsion: 6500,
        idealEdgeLength: 120,
        edgeElasticity: 90,
        nestingFactor: 1.1,
        gravity: 70,
        numIter: 600,
      } as unknown as cytoscape.LayoutOptions);
      layout.run();
    }
  }, [nodes, edges]);

  useEffect(() => {
    const instance = cy.current;
    if (!instance) return;
    instance.$('.selected').removeClass('selected');
    if (selectedNodeId) instance.getElementById(selectedNodeId).addClass('selected');
    if (selectedEdgeId) instance.getElementById(selectedEdgeId).addClass('selected');
  }, [selectedNodeId, selectedEdgeId, nodes, edges]);

  return <div ref={container} className="graph-canvas" role="img" aria-label="Interactive entity relationship graph" />;
}
