import { useState } from 'react';
import { useResource } from '../api';
import { JsonBlock, Notice, Pill } from '../components';
import { Link, useLocation } from '../router';
import {
  type GraphFinding, type GraphFindingsResponse, type GraphRulesCatalog, type GraphRuleResult,
} from '../graph';
import { segment, stamp } from '../types';

function statusTone(status: string): string {
  if (status === 'matched') return 'verified';
  if (status === 'insufficient_data') return 'attention';
  return '';
}

function statusLabel(status: string): string {
  return status.replaceAll('_', ' ');
}

function CountValue({ value }: { value: unknown }) {
  if (Array.isArray(value)) return <span className="mono">{JSON.stringify(value)}</span>;
  if (value && typeof value === 'object') return <span className="mono">{JSON.stringify(value)}</span>;
  return <span>{String(value)}</span>;
}

function FindingDetail({ finding, rule }: { finding: GraphFinding; rule?: GraphRuleResult | null }) {
  const knowledgeScope = finding.scope;
  return <div className="finding-detail">
    <div className="panel-heading">
      <div>
        <p className="eyebrow">{finding.category} rule · {finding.variant.replaceAll('_', ' ')}</p>
        <h2>{finding.rule_title}</h2>
      </div>
      <Pill tone={statusTone(finding.status)}>{statusLabel(finding.status)}</Pill>
    </div>
    <dl className="inspector-meta">
      <dt>Stable finding ID</dt><dd className="mono">{finding.id}</dd>
      <dt>Rule</dt><dd><span className="mono">{finding.rule_id}</span> · version {finding.rule_version}</dd>
      <dt>Scope</dt><dd>{finding.scope}</dd>
      <dt>Window</dt><dd>{finding.window ? `${finding.window.from || 'start'} → ${finding.window.to || 'latest'}` : 'No explicit time window'}</dd>
    </dl>
    <section className="finding-reasoning">
      <h3>Reasoning</h3>
      <p>{finding.reasoning}</p>
    </section>
    {finding.data_gaps.length > 0 && <section className="limitations">
      <h3>Data gaps / caveats</h3>
      <ul>{finding.data_gaps.map(gap => <li key={gap}>{gap}</li>)}</ul>
    </section>}
    <section>
      <h3>Counts</h3>
      <dl className="count-grid">{Object.entries(finding.counts).map(([key, value]) => <div key={key}>
        <dt>{key.replaceAll('_', ' ')}</dt><dd><CountValue value={value} /></dd>
      </div>)}</dl>
    </section>
    <section>
      <h3>Rule parameters</h3>
      <dl className="count-grid">{Object.entries(finding.parameters).map(([key, value]) => <div key={key}>
        <dt>{key.replaceAll('_', ' ')}</dt><dd><CountValue value={value} /></dd>
      </div>)}</dl>
      {rule && <details className="json-block"><summary>Rule definition · {rule.version}</summary>
        <p className="quiet">{rule.description}</p>
        <ul>{rule.data_requirements.map(item => <li key={item}>{item}</li>)}</ul>
      </details>}
    </section>
    <section>
      <div className="panel-heading">
        <h3>Entities ({finding.entities.length})</h3>
        <span className="quiet">{finding.entity_ids.length} stable IDs</span>
      </div>
      <ul className="compact-list">{finding.entities.map(entity => <li key={entity.id} className="entity-link-row">
        <div>
          <Link className="text-link mono" to={`/knowledge?entity=${segment(entity.id)}&scope=${knowledgeScope}`}>{entity.id}</Link>
          <div className="quiet">{entity.name} · {entity.type} · {entity.scope}</div>
        </div>
        <Link className="secondary button-link small" to={`/knowledge?entity=${segment(entity.id)}&scope=${knowledgeScope}`}>Explore</Link>
      </li>)}</ul>
    </section>
    <section>
      <div className="panel-heading">
        <h3>Supporting relationships ({finding.relationships.length})</h3>
        <span className="quiet">{finding.evidence_ids.length} evidence ID(s)</span>
      </div>
      <ul className="relationship-list">{finding.relationships.map(edge => <li key={edge.id}>
        <div className="panel-heading">
          <strong>{edge.type}</strong>
          <div className="inline-actions">
            <Pill>{edge.scope}</Pill>
            <Link className="text-link" to={`/knowledge?relationship=${segment(edge.id)}&scope=${knowledgeScope}`}>Open in Explorer</Link>
          </div>
        </div>
        <p className="quiet mono rel-id">{edge.id}</p>
        <div className="relationship-endpoints">
          <Link className="text-link mono" to={`/knowledge?entity=${segment(edge.source_id)}&scope=${knowledgeScope}`}>{edge.source.name}</Link>
          <span aria-hidden="true">→</span>
          <Link className="text-link mono" to={`/knowledge?entity=${segment(edge.target_id)}&scope=${knowledgeScope}`}>{edge.target.name}</Link>
        </div>
        <div className="quiet">source: <span className="mono">{edge.source_id}</span> · target: <span className="mono">{edge.target_id}</span></div>
        <div className="quiet">observed {stamp(edge.observed_at)} · first/last {stamp(edge.first_seen)} / {stamp(edge.last_seen)} · case {edge.case_id || '—'}</div>
        <div className="chip-row">evidence: {edge.evidence_ids.length ? edge.evidence_ids.map(id => <code key={id} className="chip mono">{id}</code>) : <span className="quiet">—</span>}</div>
        {edge.source_refs.length > 0 && <div className="chip-row">source refs: {edge.source_refs.map(ref => <code key={ref} className="chip mono">{ref}</code>)}</div>}
        <JsonBlock value={edge.properties} label="Relationship properties" />
      </li>)}</ul>
    </section>
    <section>
      <h3>Evidence & case provenance</h3>
      <div className="chip-row">evidence IDs: {finding.evidence_ids.length ? finding.evidence_ids.map(id => <code key={id} className="chip mono">{id}</code>) : <span className="quiet">—</span>}</div>
      <div className="chip-row">case IDs: {finding.case_ids.length ? finding.case_ids.map(id => <Link key={id} className="text-link mono" to={`/cases/${segment(id)}`}>{id}</Link>) : <span className="quiet">—</span>}</div>
      <div className="chip-row">source refs: {finding.source_refs.length ? finding.source_refs.map(ref => <code key={ref} className="chip mono">{ref}</code>) : <span className="quiet">—</span>}</div>
    </section>
  </div>;
}

export function GraphIntelligenceView() {
  const { search } = useLocation();
  const params = new URLSearchParams(search);
  const scopeParam = params.get('scope');
  const [scope, setScope] = useState(scopeParam && ['observed', 'reference', 'all'].includes(scopeParam) ? scopeParam : 'observed');
  const [timeFrom, setTimeFrom] = useState(params.get('from') ?? '');
  const [timeTo, setTimeTo] = useState(params.get('to') ?? '');
  const [category, setCategory] = useState(params.get('category') === 'security' || params.get('category') === 'structural'
    ? params.get('category')! : '');
  const [ruleId, setRuleId] = useState(params.get('rule_id') ?? '');
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(params.get('finding'));
  const [revision, setRevision] = useState(0);

  const query = new URLSearchParams();
  query.set('scope', scope);
  if (timeFrom.trim()) query.set('from', timeFrom.trim());
  if (timeTo.trim()) query.set('to', timeTo.trim());
  if (category) query.set('category', category);
  if (ruleId) query.set('rule_id', ruleId);
  query.set('limit', '100');
  const findings = useResource<GraphFindingsResponse>(`/graph-intelligence/findings?${query.toString()}`, 0, revision);
  const ruleCatalog = useResource<GraphRulesCatalog>('/graph-intelligence/rules', 0, revision);

  const inList = findings.data?.items.find(item => item.id === selectedFindingId) ?? null;
  const detailQuery = new URLSearchParams();
  detailQuery.set('scope', scope);
  if (timeFrom.trim()) detailQuery.set('from', timeFrom.trim());
  if (timeTo.trim()) detailQuery.set('to', timeTo.trim());
  const detail = useResource<{ finding: GraphFinding; rule: GraphRuleResult | null }>(
    selectedFindingId && !inList
      ? `/graph-intelligence/findings/${segment(selectedFindingId)}?${detailQuery.toString()}` : null,
    0, revision,
  );
  const selectedFinding = inList ?? detail.data?.finding ?? null;
  const selectedRule = findings.data?.rules.find(rule => rule.id === selectedFinding?.rule_id) ??
    detail.data?.rule ??
    findings.data?.rules.find(rule => rule.id === ruleId) ?? null;

  const rules = findings.data?.rules ?? [];
  const counts = {
    matched: rules.filter(rule => rule.status === 'matched').length,
    no_match: rules.filter(rule => rule.status === 'no_match').length,
    insufficient_data: rules.filter(rule => rule.status === 'insufficient_data').length,
  };

  function applyRuleFilter(id: string) {
    setRuleId(current => current === id ? '' : id);
    setSelectedFindingId(null);
  }

  return <div className="page intel-page">
    <header className="page-header">
      <div>
        <p className="eyebrow">Deterministic graph detection</p>
        <h1>Graph Intelligence</h1>
        <p className="page-lede">Versioned structural and security rules evaluate a bounded graph snapshot. Each finding exposes relationships, evidence, counts, rule parameters, and reasoning. No LLM-generated detections, anomaly-model labels, or automatic response actions are used.</p>
      </div>
      <div className="inline-actions">
        <Link className="secondary button-link" to={`/knowledge?scope=${scope}`}>Open Knowledge Graph</Link>
      </div>
    </header>

    <section className="panel intel-filters" aria-label="Graph Intelligence evaluation filters">
      <div className="filter-grid">
        <label className="field">Scope
          <select value={scope} onChange={event => { setScope(event.target.value); setSelectedFindingId(null); }}>
            <option value="observed">observed</option>
            <option value="all">all</option>
            <option value="reference">reference</option>
          </select>
        </label>
        <label className="field">Category
          <select value={category} onChange={event => { setCategory(event.target.value); setSelectedFindingId(null); }}>
            <option value="">all categories</option>
            <option value="structural">structural</option>
            <option value="security">security</option>
          </select>
        </label>
        <label className="field">Rule
          <select value={ruleId} onChange={event => { setRuleId(event.target.value); setSelectedFindingId(null); }}>
            <option value="">all rules</option>
            {(ruleCatalog.data?.items ?? findings.data?.rules ?? []).map(rule => <option key={rule.id} value={rule.id}>{rule.id}</option>)}
          </select>
        </label>
        <label className="field">From (UTC ISO)
          <input value={timeFrom} placeholder="2027-01-01T00:00:00Z" onChange={event => { setTimeFrom(event.target.value); setSelectedFindingId(null); }} />
        </label>
        <label className="field">To (UTC ISO)
          <input value={timeTo} placeholder="2027-01-02T00:00:00Z" onChange={event => { setTimeTo(event.target.value); setSelectedFindingId(null); }} />
        </label>
        <div className="field field-actions">
          <button className="primary" onClick={() => setRevision(value => value + 1)} disabled={!findings.data}>Evaluate again</button>
          <button className="secondary" onClick={() => { setScope('observed'); setCategory(''); setRuleId(''); setTimeFrom(''); setTimeTo(''); setSelectedFindingId(null); }}>Reset</button>
        </div>
      </div>
      <p className="quiet">Security rules evaluate only observed relationships carrying evidence IDs; they never read reference documents or model hypotheses. Missing schema/evidence is reported as <span className="mono">insufficient_data</span> rather than a match.</p>
      {findings.error && <Notice error>{findings.error}</Notice>}
    </section>

    {!findings.data && !findings.error && <Notice>Evaluating deterministic rules over a bounded graph snapshot…</Notice>}
    {findings.data && <>
      <div className="intel-summary panel">
        <div>
          <span className="quiet">Snapshot</span>
          <strong>{findings.data.snapshot.nodes} entities · {findings.data.snapshot.relationships} relationships</strong>
          <span className="quiet">scope {findings.data.scope}{findings.data.snapshot.truncated ? ' · truncated' : ''}</span>
        </div>
        <div>
          <span className="quiet">Rule status</span>
          <strong>{counts.matched} matched · {counts.no_match} no match · {counts.insufficient_data} insufficient data</strong>
          <span className="quiet">evaluated {stamp(findings.data.generated_at)} · {findings.data.total} finding(s) shown</span>
        </div>
        <div>
          <span className="quiet">Window</span>
          <strong>{findings.data.window.from || 'start'} → {findings.data.window.to || 'latest'}</strong>
          <span className="quiet">bounds {findings.data.limits.max_nodes} nodes / {findings.data.limits.max_relationships} relationships</span>
        </div>
      </div>
      {findings.data.warnings.map(warning => <Notice key={warning}>{warning}</Notice>)}

      <section className="panel" aria-label="Rule evaluation status">
        <div className="panel-heading">
          <h2>Rule status</h2>
          <span className="quiet">Click a rule to filter its findings</span>
        </div>
        <div className="rule-grid">{rules.map(rule => <button key={rule.id}
          className={ruleId === rule.id ? 'rule-card selected' : 'rule-card'}
          onClick={() => applyRuleFilter(rule.id)}>
          <span className="rule-card-head">
            <strong>{rule.title}</strong>
            <Pill tone={statusTone(rule.status)}>{statusLabel(rule.status)}</Pill>
          </span>
          <span className="quiet mono">{rule.id} · v{rule.version} · {rule.category}</span>
          <span className="rule-reason">{rule.reason}</span>
          <span className="rule-params">{Object.entries(rule.parameters).map(([key, value]) =>
            `${key}=${Array.isArray(value) ? JSON.stringify(value) : String(value)}`).join(' · ')}</span>
          {rule.data_gaps.length > 0 && <span className="rule-gap">Data gap: {rule.data_gaps[0]}</span>}
          {rule.finding_count > 0 && <span className="quiet">{rule.finding_count} finding(s)</span>}
        </button>)}</div>
      </section>

      <div className="intel-layout">
        <section className="panel findings-list" aria-label="Findings">
          <div className="panel-heading">
            <h2>Findings</h2>
            <span className="count">{findings.data.total}</span>
          </div>
          {findings.data.items.length === 0 ? <Notice>No matched findings for the current scope, window, and filters. Rules that returned <span className="mono">no_match</span> or <span className="mono">insufficient_data</span> remain visible above.</Notice>
            : <ul className="finding-list">{findings.data.items.map(item => <li key={item.id}>
              <button className={selectedFindingId === item.id ? 'finding-item selected' : 'finding-item'}
                onClick={() => setSelectedFindingId(item.id)}>
                <span className="finding-item-head">
                  <strong>{item.rule_title}</strong>
                  <Pill tone={statusTone(item.status)}>{item.category}</Pill>
                </span>
                <span className="quiet">{item.variant.replaceAll('_', ' ')} · {item.evidence_ids.length} evidence ID(s)</span>
                <span className="finding-item-reason">{item.reasoning}</span>
                <span className="quiet mono">{item.id}</span>
              </button>
            </li>)}</ul>}
        </section>
        <section className="panel finding-panel" aria-label="Finding detail">
          {selectedFinding ? <FindingDetail finding={selectedFinding} rule={selectedRule} /> : detail.error
            ? <Notice error>{detail.error}</Notice>
            : <div>
              <h2>Select a finding</h2>
              <p className="quiet">Choose a finding to inspect its entities, relationships, evidence IDs, counts, rule parameters, reasoning, and links into the Knowledge Graph Explorer.</p>
            </div>}
        </section>
      </div>
    </>}
  </div>;
}
