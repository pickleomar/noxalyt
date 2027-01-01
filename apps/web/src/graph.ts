export type GraphNode = {
  id: string;
  scope: string;
  type: string;
  key: string;
  name: string;
  case_ids: string[];
  evidence_ids: string[];
  source_refs: string[];
  first_seen: string | null;
  last_seen: string | null;
  properties: Record<string, unknown>;
};

export type GraphEndpoint = { id: string; name: string; type: string };

export type GraphEdge = {
  id: string;
  scope: string;
  type: string;
  source_id: string;
  target_id: string;
  source: GraphEndpoint;
  target: GraphEndpoint;
  case_id: string | null;
  evidence_ids: string[];
  source_refs: string[];
  observed_at: string | null;
  first_seen: string | null;
  last_seen: string | null;
  properties: Record<string, unknown>;
};

export type GraphExpandResponse = {
  nodes: GraphNode[];
  relationships: GraphEdge[];
  counts: { nodes: number; relationships: number };
  truncated: boolean;
  roots: string[];
  depth: number;
  direction: string;
  scope: string;
  limits: { max_nodes: number; max_edges: number };
};

export type GraphCatalog = {
  scope: string;
  entity_types: { scope: string; type: string; count: number }[];
  relationship_types: { scope: string; type: string; count: number }[];
  totals: { nodes: number; relationships: number; truncated: boolean };
};

export type ConnectedEntity = {
  id: string;
  scope: string;
  type: string;
  name: string;
  key: string;
  degree: { in: number; out: number; total: number };
};

export type GraphFinding = {
  id: string;
  rule_id: string;
  rule_version: string;
  rule_title: string;
  category: 'structural' | 'security';
  status: 'matched' | 'no_match' | 'insufficient_data';
  scope: string;
  variant: string;
  window: { from: string | null; to: string | null } | null;
  parameters: Record<string, unknown>;
  counts: Record<string, unknown>;
  reasoning: string;
  data_gaps: string[];
  entity_ids: string[];
  entities: GraphNode[];
  relationship_ids: string[];
  relationships: GraphEdge[];
  evidence_ids: string[];
  source_refs: string[];
  case_ids: string[];
};

export type GraphRuleResult = {
  id: string;
  title: string;
  category: 'structural' | 'security';
  version: string;
  description: string;
  parameters: Record<string, unknown>;
  data_requirements: string[];
  status: 'matched' | 'no_match' | 'insufficient_data';
  finding_count: number;
  reason: string;
  data_gaps: string[];
};

export type GraphRulesCatalog = {
  default_scope: string;
  parameter_policy: string;
  items: Omit<GraphRuleResult, 'status' | 'finding_count' | 'reason' | 'data_gaps'>[];
  total: number;
};

export type GraphFindingsResponse = {
  generated_at: string;
  scope: string;
  window: { from: string | null; to: string | null };
  snapshot: { nodes: number; relationships: number; truncated: boolean; scope: string };
  limits: { max_nodes: number; max_relationships: number };
  warnings: string[];
  rules: GraphRuleResult[];
  items: GraphFinding[];
  total: number;
  limit: number;
  offset: number;
};

export const NODE_COLORS: Record<string, string> = {
  Account: '#57c7bb',
  User: '#57c7bb',
  Host: '#6ea8ff',
  Process: '#b48cff',
  IP: '#efb36b',
  Domain: '#7ed487',
  File: '#c8d0dc',
  Service: '#5ccfe6',
  Alert: '#ff8f86',
  Evidence: '#a7b5c8',
  Role: '#f09bd2',
  Privilege: '#e58bb0',
  Document: '#7794b8',
  Weakness: '#9a8ef0',
  Vulnerability: '#e88888',
  Technique: '#d3a55a',
  ThreatIntel: '#9bc47a',
  Runbook: '#7db5cf',
  Guidance: '#b7a6e8',
};
export function nodeColor(type: string): string {
  return NODE_COLORS[type] ?? '#9aa9bc';
}
export function edgeColor(scope: string): string {
  return scope === 'reference' ? '#4d6079' : '#6b9e98';
}
