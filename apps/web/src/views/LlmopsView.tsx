import { useEffect, useState } from 'react';
import { useResource } from '../api';
import { JsonBlock, Notice, Pill } from '../components';
import { Link, navigate, useLocation } from '../router';
import { segment, stamp } from '../types';

type Run = {
  run_id: string;
  config_version: string;
  source_type: 'benchmark' | 'workflow' | 'slm_investigation';
  source_ref: string | null;
  dataset: string;
  model: string;
  prompt_version: string;
  retrieval_mode: string;
  agent_mode: string;
  status: string;
  metrics: Record<string, unknown>;
  failures: string[];
  created_at: string;
  updated_at: string;
};
type RunDetail = {
  run: Run;
  config: ConfigVersion | null;
  details: Record<string, unknown>;
  audit_events: AuditEvent[];
};
type ConfigVersion = {
  config_version: string;
  kind: string;
  config: Record<string, unknown>;
  config_sha256: string;
  created_at: string;
};
type AuditEvent = {
  event_id: string;
  run_id: string | null;
  case_id: string | null;
  event_type: string;
  payload_ref: string | null;
  timestamp: string;
  payload: Record<string, unknown>;
};
type Page<T> = { items: T[]; total: number; limit: number; offset: number };

const PAGE_SIZE = 25;
const sourceLabels: Record<string, string> = {
  benchmark: 'Benchmark',
  workflow: 'Workflow',
  slm_investigation: 'SLM investigation',
};

function MetricValue({ value }: { value: unknown }) {
  if (typeof value === 'number')
    return (
      <span className="mono" title={String(value)}>
        {value.toLocaleString('en-US', { maximumSignificantDigits: 7 })}
      </span>
    );
  return <JsonBlock value={value} />;
}

function MetricGrid({ metrics }: { metrics: Record<string, unknown> }) {
  const entries = Object.entries(metrics);
  if (!entries.length) return <Notice>No aggregate metrics were recorded for this run.</Notice>;
  return (
    <dl className="count-grid">
      {entries.map(([key, value]) => (
        <div key={key}>
          <dt>{key.replaceAll('_', ' ')}</dt>
          <dd>
            <MetricValue value={value} />
          </dd>
        </div>
      ))}
    </dl>
  );
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
}

function asList(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

function RunDetailSections({ details }: { details: Record<string, unknown> }) {
  const workflow = asRecord(details.workflow);
  const proposals = asList(details.proposals);
  const extra = Object.fromEntries(Object.entries(details).filter(([key]) => !['workflow', 'proposals'].includes(key)));
  const findings = workflow ? asList(workflow.findings) : [];
  const evidenceIds = workflow ? asList(workflow.evidence_ids) : [];
  const retrievalRefs = workflow ? asList(workflow.retrieval_refs) : [];
  const provenance = workflow ? asList(workflow.retrieval_provenance) : [];
  const toolTraces = workflow ? asList(workflow.tool_traces) : [];
  const checkpoints = workflow ? asList(workflow.checkpoints) : [];
  const limitations = workflow ? asList(workflow.limitations) : [];
  return (
    <>
      {workflow ? (
        <>
          <section>
            <h3>Investigation findings ({findings.length})</h3>
            {findings.length === 0 ? (
              <Notice>No workflow findings were recorded.</Notice>
            ) : (
              <ul className="compact-list">
                {findings.map((entry, index) => {
                  const item = asRecord(entry) || {};
                  const ids = asList(item.evidence_ids);
                  return (
                    <li key={index}>
                      <div className="panel-heading">
                        <strong>{String(item.finding ?? 'Finding')}</strong>
                        <Pill>{String(item.status ?? workflow.status ?? 'recorded')}</Pill>
                      </div>
                      {ids.length > 0 && (
                        <div className="chip-row">
                          evidence:{' '}
                          {ids.map((id) => (
                            <code key={String(id)} className="chip mono">
                              {String(id)}
                            </code>
                          ))}
                        </div>
                      )}
                      {asList(item.limitations).length > 0 && (
                        <ul className="plain-list">
                          {asList(item.limitations).map((text, i) => (
                            <li key={i}>{String(text)}</li>
                          ))}
                        </ul>
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
          </section>
          <section>
            <h3>Retrieval context & provenance</h3>
            {evidenceIds.length > 0 && (
              <div className="chip-row">
                case evidence:{' '}
                {evidenceIds.map((id) => (
                  <code key={String(id)} className="chip mono">
                    {String(id)}
                  </code>
                ))}
              </div>
            )}
            {retrievalRefs.length === 0 && provenance.length === 0 ? (
              <Notice>
                No approved reference-knowledge retrieval provenance was recorded for this run
                {workflow.status ? ` (status ${String(workflow.status)})` : ''}.
              </Notice>
            ) : (
              <>
                {retrievalRefs.length > 0 && (
                  <div className="chip-row">
                    retrieval refs:{' '}
                    {retrievalRefs.map((ref, i) => (
                      <code key={i} className="chip mono">
                        {typeof ref === 'string' ? ref : JSON.stringify(ref)}
                      </code>
                    ))}
                  </div>
                )}
                {provenance.length > 0 && (
                  <ul className="compact-list">
                    {provenance.map((entry, i) => (
                      <li key={i}>
                        <JsonBlock value={entry} label={`Retrieval provenance ${i + 1}`} open={i === 0} />
                      </li>
                    ))}
                  </ul>
                )}
              </>
            )}
          </section>
          <section>
            <h3>Tool traces ({toolTraces.length})</h3>
            {toolTraces.length === 0 ? (
              <Notice>No tool traces were recorded.</Notice>
            ) : (
              <ul className="compact-list">
                {toolTraces.map((entry, i) => {
                  const trace = asRecord(entry);
                  return (
                    <li key={i}>
                      {trace ? (
                        <dl className="count-grid">
                          {Object.entries(trace).map(([key, value]) => (
                            <div key={key}>
                              <dt>{key.replaceAll('_', ' ')}</dt>
                              <dd>
                                {typeof value === 'object' && value !== null ? (
                                  <JsonBlock value={value} />
                                ) : (
                                  String(value)
                                )}
                              </dd>
                            </div>
                          ))}
                        </dl>
                      ) : (
                        <JsonBlock value={entry} />
                      )}
                    </li>
                  );
                })}
              </ul>
            )}
          </section>
          <section>
            <h3>Workflow checkpoints ({checkpoints.length})</h3>
            {checkpoints.length === 0 ? (
              <Notice>No checkpoints were recorded.</Notice>
            ) : (
              <ol className="checkpoint-list">
                {checkpoints.map((entry, i) => {
                  const step = asRecord(entry) || {};
                  return (
                    <li key={i}>
                      <span className="mono">{String(step.step ?? `step ${i + 1}`)}</span>
                      <Pill tone={step.status === 'complete' ? 'verified' : ''}>
                        {String(step.status ?? 'recorded')}
                      </Pill>
                      {step.mode !== undefined && <span className="quiet">mode {String(step.mode)}</span>}
                    </li>
                  );
                })}
              </ol>
            )}
          </section>
          {limitations.length > 0 && (
            <section className="limitations">
              <h3>Workflow limitations</h3>
              <ul>
                {limitations.map((text, i) => (
                  <li key={i}>{String(text)}</li>
                ))}
              </ul>
            </section>
          )}
        </>
      ) : null}
      {proposals.length > 0 && (
        <section>
          <h3>Linked action proposals ({proposals.length})</h3>
          <ul className="relationship-list">
            {proposals.map((entry, i) => {
              const linked = asRecord(entry) || {};
              const proposal = asRecord(linked.proposal) || {};
              const approvals = asList(linked.approvals);
              const receipts = asList(linked.receipts);
              return (
                <li key={String(proposal.proposal_id ?? i)}>
                  <div className="panel-heading">
                    <strong>
                      {String(proposal.action_type ?? 'proposal')} · {String(proposal.target ?? '')}
                    </strong>
                    <Pill
                      tone={
                        proposal.status === 'executed' ? 'verified' : proposal.status === 'rejected' ? 'attention' : ''
                      }
                    >
                      {String(proposal.status ?? 'unknown')}
                    </Pill>
                  </div>
                  <div className="quiet mono">
                    {String(proposal.proposal_id ?? '')} · SHA-256 {String(proposal.proposal_sha256 ?? '').slice(0, 16)}
                    …
                  </div>
                  <div className="quiet">
                    approvals: {approvals.length} · receipts: {receipts.length}
                  </div>
                  {approvals.map((approval, j) => {
                    const item = asRecord(approval) || {};
                    return (
                      <div key={j} className="quiet">
                        decision: <strong>{String(item.decision ?? '')}</strong> by {String(item.actor ?? '')} ·{' '}
                        {stamp(String(item.timestamp ?? ''))}
                      </div>
                    );
                  })}
                  {receipts.map((receipt, j) => {
                    const item = asRecord(receipt) || {};
                    return (
                      <div key={j} className="quiet">
                        receipt: <strong>{String(item.status ?? '')}</strong> · {String(item.outcome ?? '')} ·{' '}
                        {asList(item.verification_refs).join(', ') || 'no refs'}
                      </div>
                    );
                  })}
                </li>
              );
            })}
          </ul>
        </section>
      )}
      <section>
        <h3>Run metadata</h3>
        {Object.keys(extra).length > 0 ? (
          <JsonBlock value={extra} label="Redacted run detail projection" open />
        ) : (
          <Notice>No additional run details.</Notice>
        )}
      </section>
    </>
  );
}

function AuditEvents({ events }: { events: AuditEvent[] }) {
  if (!events.length) return <Notice>No audit events for this run.</Notice>;
  return (
    <ul className="audit-list">
      {events.map((event) => (
        <li key={event.event_id}>
          <div className="audit-head">
            <span className="mono audit-type">{event.event_type}</span>
            <time dateTime={event.timestamp}>{stamp(event.timestamp)}</time>
          </div>
          <div className="quiet">
            {event.run_id && (
              <>
                run <span className="mono">{event.run_id}</span> ·{' '}
              </>
            )}
            {event.case_id && (
              <>
                case{' '}
                <Link className="text-link mono" to={`/cases/${segment(event.case_id)}`}>
                  {event.case_id}
                </Link>{' '}
                ·{' '}
              </>
            )}
            {event.payload_ref || 'no payload ref'}
          </div>
          {event.payload && <JsonBlock value={event.payload} label="Event payload" />}
        </li>
      ))}
    </ul>
  );
}

export function LlmopsView() {
  const { pathname } = useLocation();
  const runId = pathname.startsWith('/llmops/') ? decodeURIComponent(pathname.slice('/llmops/'.length)) : '';
  const [tab, setTab] = useState<'runs' | 'configs' | 'audit'>('runs');
  const [revision, setRevision] = useState(0);

  // Runs filters and paging
  const [sourceType, setSourceType] = useState('');
  const [dataset, setDataset] = useState('');
  const [model, setModel] = useState('');
  const [configVersion, setConfigVersion] = useState('');
  const [status, setStatus] = useState('');
  const [runPage, setRunPage] = useState(0);

  const runQuery = new URLSearchParams();
  runQuery.set('limit', String(PAGE_SIZE));
  runQuery.set('offset', String(runPage * PAGE_SIZE));
  if (sourceType) runQuery.set('source_type', sourceType);
  if (dataset.trim()) runQuery.set('dataset', dataset.trim());
  if (model.trim()) runQuery.set('model', model.trim());
  if (configVersion.trim()) runQuery.set('config_version', configVersion.trim());
  if (status.trim()) runQuery.set('status', status.trim());
  const runs = useResource<Page<Run>>(`/llmops/runs?${runQuery.toString()}`, 0, revision);
  const runDetail = useResource<RunDetail>(runId ? `/llmops/runs/${segment(runId)}` : null, 0, revision);

  // Configurations
  const [configPage, setConfigPage] = useState(0);
  const [selectedConfigVersion, setSelectedConfigVersion] = useState('');
  const configs = useResource<Page<ConfigVersion>>(
    `/llmops/config-versions?limit=${PAGE_SIZE}&offset=${configPage * PAGE_SIZE}`,
    0,
    revision,
  );
  useEffect(() => {
    if (tab !== 'configs') return;
    if (selectedConfigVersion) return;
    const first = configs.data?.items?.[0];
    if (first) setSelectedConfigVersion(first.config_version);
  }, [tab, configs.data, selectedConfigVersion]);
  const configDetail = useResource<ConfigVersion>(
    selectedConfigVersion ? `/llmops/config-versions/${segment(selectedConfigVersion)}` : null,
    0,
    revision,
  );

  // Global audit
  const [auditPage, setAuditPage] = useState(0);
  const [auditRunId, setAuditRunId] = useState('');
  const [auditCaseId, setAuditCaseId] = useState('');
  const [auditEventType, setAuditEventType] = useState('');
  const auditQuery = new URLSearchParams();
  auditQuery.set('limit', '50');
  auditQuery.set('offset', String(auditPage * 50));
  if (auditRunId.trim()) auditQuery.set('run_id', auditRunId.trim());
  if (auditCaseId.trim()) auditQuery.set('case_id', auditCaseId.trim());
  if (auditEventType.trim()) auditQuery.set('event_type', auditEventType.trim());
  const audit = useResource<Page<AuditEvent>>(`/audit-events?${auditQuery.toString()}`, 0, revision);

  function selectTab(next: 'runs' | 'configs' | 'audit') {
    setTab(next);
    if (next === 'runs' && runId) navigate('/llmops');
  }

  const detail = runDetail.data;
  const configItems = configs.data?.items ?? [];

  return (
    <div className="page llmops-page">
      <header className="page-header">
        <div>
          <h1>LLMOps & Audit</h1>
        </div>
        <div className="inline-actions">
          <button className="secondary" onClick={() => setRevision((value) => value + 1)}>
            Refresh registry
          </button>
        </div>
      </header>

      <nav className="subtabs llmops-tabs" role="tablist" aria-label="LLMOps sections">
        <button role="tab" aria-selected={tab === 'runs'} onClick={() => selectTab('runs')}>
          Runs & investigation traces
        </button>
        <button role="tab" aria-selected={tab === 'configs'} onClick={() => selectTab('configs')}>
          Configuration versions
        </button>
        <button role="tab" aria-selected={tab === 'audit'} onClick={() => selectTab('audit')}>
          Global audit events
        </button>
      </nav>

      {tab === 'runs' && (
        <>
          {runId ? (
            <div className="llmops-detail-layout">
              <aside className="panel run-sidebar">
                <div className="panel-heading">
                  <h2>Registry runs</h2>
                  <Link className="text-link" to="/llmops">
                    All runs
                  </Link>
                </div>
                <RunList runs={runs} runId={runId} />
              </aside>
              <main className="panel run-detail">
                {runDetail.error ? (
                  <Notice error>{runDetail.error}</Notice>
                ) : !detail ? (
                  <Notice>Loading run detail…</Notice>
                ) : (
                  <>
                    <div className="panel-heading">
                      <div>
                        <p className="eyebrow">{sourceLabels[detail.run.source_type] ?? detail.run.source_type}</p>
                        <h2 className="mono run-id-title">{detail.run.run_id}</h2>
                      </div>
                      <Pill
                        tone={
                          detail.run.status === 'completed'
                            ? 'verified'
                            : detail.run.status === 'failed'
                              ? 'attention'
                              : ''
                        }
                      >
                        {detail.run.status}
                      </Pill>
                    </div>
                    <dl className="metadata">
                      <div>
                        <dt>Dataset / profile</dt>
                        <dd>{detail.run.dataset}</dd>
                      </div>
                      <div>
                        <dt>Model</dt>
                        <dd>{detail.run.model}</dd>
                      </div>
                      <div>
                        <dt>Prompt version</dt>
                        <dd>{detail.run.prompt_version}</dd>
                      </div>
                      <div>
                        <dt>Retrieval / agent</dt>
                        <dd>
                          {detail.run.retrieval_mode} / {detail.run.agent_mode}
                        </dd>
                      </div>
                      <div>
                        <dt>Created / updated (UTC)</dt>
                        <dd>
                          {stamp(detail.run.created_at)}
                          <br />
                          {stamp(detail.run.updated_at)}
                        </dd>
                      </div>
                      <div>
                        <dt>Source ref</dt>
                        <dd>
                          {detail.run.source_ref ? (
                            detail.run.source_type === 'benchmark' ? (
                              <span className="mono">{detail.run.source_ref}</span>
                            ) : (
                              <Link className="text-link mono" to={`/cases/${segment(detail.run.source_ref)}`}>
                                {detail.run.source_ref}
                              </Link>
                            )
                          ) : (
                            '—'
                          )}
                        </dd>
                      </div>
                    </dl>
                    <section>
                      <h3>Aggregate metrics</h3>
                      <MetricGrid metrics={detail.run.metrics} />
                    </section>
                    {detail.run.failures.length > 0 && (
                      <section className="limitations">
                        <h3>Recorded failures</h3>
                        <ul>
                          {detail.run.failures.map((failure, index) => (
                            <li key={index}>{failure}</li>
                          ))}
                        </ul>
                      </section>
                    )}
                    <section>
                      <div className="panel-heading">
                        <h3>Configuration version</h3>
                        {detail.config && (
                          <button
                            className="link-button"
                            onClick={() => {
                              setSelectedConfigVersion(detail.config!.config_version);
                              setTab('configs');
                            }}
                          >
                            Inspect in configurations tab
                          </button>
                        )}
                      </div>
                      {detail.config ? (
                        <>
                          <dl className="inspector-meta">
                            <dt>Config version</dt>
                            <dd className="mono">{detail.config.config_version}</dd>
                            <dt>Kind</dt>
                            <dd>{detail.config.kind}</dd>
                            <dt>SHA-256</dt>
                            <dd className="mono hash-wrap">{detail.config.config_sha256}</dd>
                            <dt>Created (UTC)</dt>
                            <dd>{stamp(detail.config.created_at)}</dd>
                          </dl>
                          <JsonBlock value={detail.config.config} label="Configuration JSON" />
                        </>
                      ) : (
                        <Notice>No configuration version is recorded for this run.</Notice>
                      )}
                    </section>
                    <RunDetailSections details={detail.details} />
                    <section>
                      <h3>Run audit events ({detail.audit_events.length})</h3>
                      <AuditEvents events={detail.audit_events} />
                    </section>
                  </>
                )}
              </main>
            </div>
          ) : (
            <>
              <section className="panel" aria-label="LLMOps run filters">
                <div className="panel-heading">
                  <h2>Run filters</h2>
                  <button
                    className="link-button"
                    onClick={() => {
                      setSourceType('');
                      setDataset('');
                      setModel('');
                      setConfigVersion('');
                      setStatus('');
                      setRunPage(0);
                    }}
                  >
                    Reset filters
                  </button>
                </div>
                <div className="filter-grid">
                  <label className="field">
                    Source type
                    <select
                      value={sourceType}
                      onChange={(event) => {
                        setSourceType(event.target.value);
                        setRunPage(0);
                      }}
                    >
                      <option value="">all</option>
                      <option value="benchmark">benchmark</option>
                      <option value="workflow">workflow</option>
                      <option value="slm_investigation">slm investigation</option>
                    </select>
                  </label>
                  <label className="field">
                    Dataset
                    <input
                      value={dataset}
                      placeholder="enpcs-replay:web-audit-v1"
                      onChange={(event) => {
                        setDataset(event.target.value);
                        setRunPage(0);
                      }}
                    />
                  </label>
                  <label className="field">
                    Model
                    <input
                      value={model}
                      placeholder="model alias"
                      onChange={(event) => {
                        setModel(event.target.value);
                        setRunPage(0);
                      }}
                    />
                  </label>
                  <label className="field">
                    Config version
                    <input
                      value={configVersion}
                      placeholder="cfg:…"
                      onChange={(event) => {
                        setConfigVersion(event.target.value);
                        setRunPage(0);
                      }}
                    />
                  </label>
                  <label className="field">
                    Status
                    <input
                      value={status}
                      placeholder="completed"
                      onChange={(event) => {
                        setStatus(event.target.value);
                        setRunPage(0);
                      }}
                    />
                  </label>
                </div>
                <p className="quiet">
                  ENPCS aggregate scores and Market-lab aggregate scores are profiles of different datasets; compare
                  only same-profile runs and never compare ENPCS aggregates directly with Market-lab scores.
                </p>
              </section>
              <div className="llmops-list-layout">
                <div className="runs-panel">
                  <RunList runs={runs} runId={runId} />
                  {runs.data && (runPage > 0 || runs.data.total > PAGE_SIZE) && (
                    <nav className="pagination" aria-label="Run pages">
                      <button onClick={() => setRunPage(Math.max(0, runPage - 1))} disabled={runPage === 0}>
                        Previous
                      </button>
                      <span className="quiet">
                        Page {runPage + 1} of {Math.max(1, Math.ceil(runs.data.total / PAGE_SIZE))}
                      </span>
                      <button
                        onClick={() => setRunPage(runPage + 1)}
                        disabled={(runPage + 1) * PAGE_SIZE >= runs.data.total}
                      >
                        Next
                      </button>
                    </nav>
                  )}
                </div>
                <details className="llmops-help">
                  <summary>Registry notes</summary>
                  <ul>
                    <li>
                      Benchmark entries retain aggregate metrics, dataset/profile labels, configuration hashes, and
                      artifact paths only.
                    </li>
                    <li>Workflow and SLM investigation runs link back to the saved case and global audit trail.</li>
                    <li>
                      All registry and audit reads require at least the viewer role when authentication is enabled.
                    </li>
                  </ul>
                  <div className="inline-actions">
                    <Link className="text-link" to="/cases">
                      Open cases workspace
                    </Link>
                    <Link className="text-link" to="/knowledge">
                      Knowledge Graph
                    </Link>
                    <Link className="text-link" to="/graph-intelligence">
                      Graph Intelligence
                    </Link>
                  </div>
                </details>
              </div>
            </>
          )}
        </>
      )}

      {tab === 'configs' && (
        <div className="configs-layout">
          <section className="panel configs-list">
            <div className="panel-heading">
              <h2>Configuration versions</h2>
              {configs.data && <span className="count">{configs.data.total}</span>}
            </div>
            {configs.error ? (
              <Notice error>{configs.error}</Notice>
            ) : !configs.data ? (
              <Notice>Loading configuration versions…</Notice>
            ) : configItems.length === 0 ? (
              <Notice>No configuration versions have been recorded.</Notice>
            ) : (
              <ul className="compact-list">
                {configItems.map((item) => (
                  <li key={item.config_version}>
                    <button
                      className={selectedConfigVersion === item.config_version ? 'config-row selected' : 'config-row'}
                      onClick={() => setSelectedConfigVersion(item.config_version)}
                    >
                      <span>
                        <Pill>{item.kind}</Pill> <span className="mono">{item.config_version}</span>
                      </span>
                      <span className="quiet">
                        SHA-256 {item.config_sha256.slice(0, 16)}… · {stamp(item.created_at)}
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
            {configs.data && configs.data.total > PAGE_SIZE && (
              <nav className="pagination" aria-label="Configuration pages">
                <button onClick={() => setConfigPage(Math.max(0, configPage - 1))} disabled={configPage === 0}>
                  Previous
                </button>
                <button
                  onClick={() => setConfigPage(configPage + 1)}
                  disabled={(configPage + 1) * PAGE_SIZE >= configs.data.total}
                >
                  Next
                </button>
              </nav>
            )}
          </section>
          <section className="panel config-detail">
            <div className="panel-heading">
              <h2>Configuration detail</h2>
            </div>
            {configDetail.error ? (
              <Notice error>{configDetail.error}</Notice>
            ) : !configDetail.data ? (
              <Notice>Select a configuration version.</Notice>
            ) : (
              <>
                <dl className="inspector-meta">
                  <dt>Config version</dt>
                  <dd className="mono">{configDetail.data.config_version}</dd>
                  <dt>Kind</dt>
                  <dd>{configDetail.data.kind}</dd>
                  <dt>SHA-256</dt>
                  <dd className="mono hash-wrap">{configDetail.data.config_sha256}</dd>
                  <dt>Created (UTC)</dt>
                  <dd>{stamp(configDetail.data.created_at)}</dd>
                </dl>
                <JsonBlock value={configDetail.data.config} label="Configuration JSON" open />
              </>
            )}
          </section>
        </div>
      )}

      {tab === 'audit' && (
        <section className="panel">
          <div className="panel-heading">
            <h2>Global audit events</h2>
            {audit.data && <span className="count">{audit.data.total}</span>}
          </div>
          <div className="filter-grid">
            <label className="field">
              Run ID
              <input
                value={auditRunId}
                placeholder="workflow / SLM / benchmark run ID"
                onChange={(event) => {
                  setAuditRunId(event.target.value);
                  setAuditPage(0);
                }}
              />
            </label>
            <label className="field">
              Case ID
              <input
                value={auditCaseId}
                placeholder="saved case ID"
                onChange={(event) => {
                  setAuditCaseId(event.target.value);
                  setAuditPage(0);
                }}
              />
            </label>
            <label className="field">
              Event type
              <input
                value={auditEventType}
                placeholder="proposal.approved"
                onChange={(event) => {
                  setAuditEventType(event.target.value);
                  setAuditPage(0);
                }}
              />
            </label>
          </div>
          {audit.error ? (
            <Notice error>{audit.error}</Notice>
          ) : !audit.data ? (
            <Notice>Loading audit events…</Notice>
          ) : audit.data.items.length === 0 ? (
            <Notice>No audit events match the filters.</Notice>
          ) : (
            <ul className="audit-list">
              {audit.data.items.map((event) => (
                <li key={event.event_id}>
                  <div className="audit-head">
                    <span className="mono audit-type">{event.event_type}</span>
                    <time dateTime={event.timestamp}>{stamp(event.timestamp)}</time>
                  </div>
                  <div className="quiet">
                    {event.run_id && (
                      <>
                        run{' '}
                        <Link className="text-link mono" to={`/llmops/${segment(event.run_id)}`}>
                          {event.run_id}
                        </Link>{' '}
                        ·{' '}
                      </>
                    )}
                    {event.case_id && (
                      <>
                        case{' '}
                        <Link className="text-link mono" to={`/cases/${segment(event.case_id)}`}>
                          {event.case_id}
                        </Link>{' '}
                        ·{' '}
                      </>
                    )}
                    {event.payload_ref || 'no payload ref'}
                  </div>
                  {event.payload && <JsonBlock value={event.payload} label="Event payload" />}
                </li>
              ))}
            </ul>
          )}
          {audit.data && audit.data.total > 50 && (
            <nav className="pagination" aria-label="Audit pages">
              <button onClick={() => setAuditPage(Math.max(0, auditPage - 1))} disabled={auditPage === 0}>
                Previous
              </button>
              <span className="quiet">
                Page {auditPage + 1} of {Math.max(1, Math.ceil(audit.data.total / 50))}
              </span>
              <button onClick={() => setAuditPage(auditPage + 1)} disabled={(auditPage + 1) * 50 >= audit.data.total}>
                Next
              </button>
            </nav>
          )}
        </section>
      )}
    </div>
  );
}

function RunList({ runs, runId }: { runs: { data?: Page<Run>; error?: string; errorStatus?: number }; runId: string }) {
  if (runs.error) return <Notice error>{runs.error}</Notice>;
  if (!runs.data) return <Notice>Loading registry runs…</Notice>;
  if (!runs.data.items.length)
    return (
      <Notice>
        No registered runs match the current filters. Ingest a benchmark summary or run a case workflow/SLM
        investigation.
      </Notice>
    );
  if (!runId) return <Comparison items={runs.data.items} total={runs.data.total} />;
  return (
    <>
      <ul className="compact-list run-list">
        {runs.data.items.map((run) => (
          <li key={run.run_id}>
            <Link
              className={run.run_id === runId ? 'run-row selected' : 'run-row'}
              to={`/llmops/${segment(run.run_id)}`}
            >
              <span className="run-row-head">
                <Pill>{sourceLabels[run.source_type] ?? run.source_type}</Pill>
                <Pill tone={run.status === 'completed' ? 'verified' : run.status === 'failed' ? 'attention' : ''}>
                  {run.status}
                </Pill>
              </span>
              <strong className="mono">{run.run_id}</strong>
              <span>
                {run.dataset} · {run.model}
              </span>
              <span className="quiet">
                config {run.config_version} · updated {stamp(run.updated_at)}
              </span>
            </Link>
          </li>
        ))}
      </ul>
      <p className="quiet">{runs.data.total} run(s)</p>
    </>
  );
}

function Comparison({ items, total }: { items: Run[]; total: number }) {
  const [chosen, setChosen] = useState<string[]>([]);
  const pair = items.filter((r) => chosen.includes(r.run_id));
  const metrics = Array.from(new Set(pair.flatMap((r) => Object.keys(r.metrics))));
  return (
    <>
      <div className="panel-heading">
        <h2>Runs · {total}</h2>
        <span className="quiet">Select two runs from the same dataset and source to compare</span>
      </div>
      {pair.length === 2 && (
        <div className="table-scroll comparison">
          <table>
            <thead>
              <tr>
                <th>Comparison</th>
                {pair.map((r) => (
                  <th key={r.run_id}>
                    {r.model} · {r.run_id.slice(-12)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {(['config_version', 'prompt_version', 'retrieval_mode', 'agent_mode', 'status'] as const).map((k) => (
                <tr key={k}>
                  <th>{k.replaceAll('_', ' ')}</th>
                  {pair.map((r) => (
                    <td key={r.run_id} className="mono">
                      {r[k] || '—'}
                    </td>
                  ))}
                </tr>
              ))}
              {metrics.map((k) => (
                <tr key={k}>
                  <th>{k.replaceAll('_', ' ')}</th>
                  {pair.map((r) => (
                    <td key={r.run_id}>
                      <MetricValue value={r.metrics[k]} />
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <div className="table-scroll">
        <table className="runs">
          <thead>
            <tr>
              <th>Compare</th>
              <th>Run ID</th>
              <th>Source</th>
              <th>Dataset</th>
              <th>Model</th>
              <th>Retrieval</th>
              <th>Status</th>
              <th>Updated (UTC)</th>
            </tr>
          </thead>
          <tbody>
            {items.map((r) => {
              const checked = chosen.includes(r.run_id);
              return (
                <tr
                  key={r.run_id}
                  className={checked ? 'selected' : ''}
                  onClick={(e) => {
                    if (!(e.target as HTMLElement).closest('a,input')) navigate('/llmops/' + segment(r.run_id));
                  }}
                >
                  <td>
                    <input
                      aria-label={'Compare ' + r.run_id}
                      type="checkbox"
                      checked={checked}
                      disabled={
                        !checked &&
                        (pair.length === 2 ||
                          pair.some((other) => other.dataset !== r.dataset || other.source_type !== r.source_type))
                      }
                      onChange={() =>
                        setChosen(checked ? chosen.filter((id) => id !== r.run_id) : [...chosen, r.run_id])
                      }
                    />
                  </td>
                  <td>
                    <Link className="mono" to={'/llmops/' + segment(r.run_id)} title={r.run_id}>
                      {r.run_id}
                    </Link>
                  </td>
                  <td>{sourceLabels[r.source_type]}</td>
                  <td>{r.dataset || '—'}</td>
                  <td className="mono">{r.model || '—'}</td>
                  <td>{r.retrieval_mode || '—'}</td>
                  <td>
                    <Pill tone={r.status === 'completed' ? 'verified' : r.status === 'failed' ? 'attention' : ''}>
                      {r.status}
                    </Pill>
                  </td>
                  <td>
                    <time>{stamp(r.updated_at).replace(' UTC', '')}</time>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </>
  );
}
