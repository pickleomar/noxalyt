import { useEffect, useRef, useState, type ReactNode } from 'react';
import { useResource } from '../api';
import { EvidenceDrawer, JsonBlock, Notice, Pill, postJson } from '../components';
import { Link, navigate, useLocation, useSession } from '../router';
import {
  segment, shortTime, stamp, title,
  type Alert, type Case, type Detail, type FeedStatus, type Finding, type Page,
  type SourceCoverage, type SourceSummary, type SourcesResponse,
} from '../types';

const PAGE_SIZE = 25;
const queueNames: Record<string, string> = {
  alerts: 'Alerts', observations: 'Observations', cases: 'Cases',
};

type SlmJob = {
  run_id: string; model: string; created_at: string; state: 'running' | 'complete' | 'failed';
  error: string | null;
  result: {
    decision: {
      verdict: string; risk: string;
      claims: { kind: string; text: string; evidence_ids: string[] }[];
      limitations: string[]; next_step: string;
    };
    metrics: { model: string; source: string; elapsed_s: number; unavailable_evidence_count?: number };
  } | null;
};

function timelineLabel(row: Finding['timeline'][number]) {
  if (row.event_type === 'http_access') return `Proxy request · ${row.outcome}`;
  if (row.event_type === 'session_user_agent_changed') return 'User-agent fingerprint changed';
  if (row.event_type === 'login_success') return 'Successful sign-in';
  return row.outcome === 'success' ? 'Successful login' : 'Failed login';
}

function SlmPanel({ caseId, readOnly, citation }: {
  caseId: string; readOnly: boolean; citation: (id: string, label: string) => ReactNode;
}) {
  const session = useSession();
  const route = `/cases/${segment(caseId)}/slm-investigations`;
  const runs = useResource<{ items: SlmJob[] }>(route, 1500);
  const [selectedRun, setSelectedRun] = useState('');
  const [submitted, setSubmitted] = useState<SlmJob | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const items = runs.data?.items ?? [];
  const selected = items.find(item => item.run_id === selectedRun) ??
    (submitted?.run_id === selectedRun ? submitted : items[0]);
  const active = items.some(item => item.state === 'running') ||
    (submitted !== null && !items.some(item => item.run_id === submitted.run_id));
  const decision = selected?.result?.decision;
  const canRun = session.permissions.analyze && !readOnly;

  async function startInvestigation() {
    setSubmitting(true);
    setError('');
    try {
      const job = await postJson<SlmJob>(route);
      setSubmitted(job);
      setSelectedRun(job.run_id);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSubmitting(false);
    }
  }

  return <section className="panel slm-investigation" aria-label="AI investigation">
    <div className="panel-heading">
      <h2>AI investigation</h2>
      {canRun ? <button className="primary" onClick={startInvestigation} disabled={submitting || active}>
        {submitting || active ? 'Investigation running…' : 'Run AI investigation'}
      </button> : <Pill>{!session.permissions.analyze ? 'Viewer read-only' : readOnly ? 'Read-only case' : 'Analyst role required'}</Pill>}
    </div>
    {error && <Notice error>{error}</Notice>}
    {runs.error && <Notice error>{runs.error}</Notice>}
    {items.length > 1 && <label className="slm-history">Previous runs
      <select value={selected?.run_id ?? ''} onChange={event => setSelectedRun(event.target.value)}>
        {selected && !items.some(item => item.run_id === selected.run_id) &&
          <option value={selected.run_id}>New investigation</option>}
        {items.map(item => <option key={item.run_id} value={item.run_id}>
          {stamp(item.created_at)} · {item.model}
        </option>)}
      </select>
    </label>}
    {selected?.state === 'running' && <Notice>Verifying cited records and evaluating the case locally…</Notice>}
    {selected?.state === 'failed' && <Notice error>{selected.error || 'The investigation did not complete.'}</Notice>}
    {decision && <>
      <p className="slm-model-name">
        {selected.result?.metrics.source === 'evidence_guard' ? 'Evidence check' : selected.result?.metrics.model}
        {' · '}{selected.result?.metrics.elapsed_s.toFixed(2)} s
        {selected && <Link className="text-link inline-link" to={`/llmops/${segment(selected.run_id)}`}>View in LLMOps</Link>}
      </p>
      {Boolean(selected.result?.metrics.unavailable_evidence_count) && <Notice>
        {selected.result?.metrics.unavailable_evidence_count} cited records were unavailable to the model.
      </Notice>}
      <dl className="metadata">
        <div><dt>Verdict</dt><dd>{decision.verdict.replaceAll('_', ' ')}</dd></div>
        <div><dt>Risk</dt><dd>{decision.risk}</dd></div>
        <div><dt>Recommended next step</dt><dd>{decision.next_step.replaceAll('_', ' ')}</dd></div>
      </dl>
      {decision.claims.length > 0 && <ul className="observation-evidence">
        {decision.claims.map((claim, i) => <li key={i}>
          <p>{claim.text}</p>
          {claim.evidence_ids.map(id => <span key={id}>{citation(id, `Evidence ${id.slice(0, 12)}…`)}</span>)}
        </li>)}
      </ul>}
      {decision.limitations.length > 0 && <div className="limitations"><h3>Limitations</h3>
        <ul>{decision.limitations.map((text, i) => <li key={i}>{text}</li>)}</ul></div>}
    </>}
    {!selected && !runs.error && <p>{readOnly
      ? 'Saved investigations are available here when the case has been reviewed.'
      : 'Run an investigation to get an evidence-cited second opinion.'}</p>}
  </section>;
}

type WorkflowRun = {
  run_id: string; case_id: string; created_at: string; status: string;
  config: Record<string, unknown>; result: Record<string, unknown>;
};
type Proposal = {
  proposal_id: string; case_id: string; run_id: string | null; created_at: string;
  action_type: string; target: string; parameters: Record<string, unknown>;
  evidence_ids: string[]; rationale: string; risk: string; status: string;
  proposal_sha256: string; proposal_version: number; proposal_hash_valid: boolean;
};
type Approval = {
  proposal_id: string; decision: string; actor: string; timestamp: string;
  reason: string | null; proposal_sha256: string;
};
type Receipt = {
  proposal_id: string; status: string; outcome: string; verification_refs: string[];
  timestamp: string; proposal_sha256: string; idempotency_key: string;
};
type ProposalDetail = { proposal: Proposal; approvals: Approval[]; receipts: Receipt[] };
type AuditEvent = {
  event_id: string; run_id: string | null; case_id: string | null;
  event_type: string; payload_ref: string | null; timestamp: string;
  payload: Record<string, unknown>;
};

function CaseOperations({ caseId }: { caseId: string }) {
  const session = useSession();
  const canAnalyze = session.permissions.analyze;
  const canAdmin = session.permissions.admin;
  const [revision, setRevision] = useState(0);
  const [tab, setTab] = useState<'workflow' | 'audit'>('workflow');
  const [selectedProposalId, setSelectedProposalId] = useState('');
  const [decision, setDecision] = useState<'approved' | 'rejected'>('approved');
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');
  const base = `/cases/${segment(caseId)}`;
  const runs = useResource<{ items: WorkflowRun[] }>(`${base}/workflow-runs`, 0, revision);
  const proposals = useResource<{ items: Proposal[] }>(`${base}/proposals`, 0, revision);
  const audit = useResource<{ items: AuditEvent[] }>(`${base}/audit-events`, 0, revision);
  const detail = useResource<ProposalDetail>(
    selectedProposalId ? `/proposals/${segment(selectedProposalId)}` : null, 0, revision,
  );

  useEffect(() => {
    const items = proposals.data?.items ?? [];
    if (!selectedProposalId && items.length) setSelectedProposalId(items[0].proposal_id);
  }, [proposals.data, selectedProposalId]);

  async function runAction(label: string, action: () => Promise<unknown>, success: string) {
    setBusy(label);
    setError('');
    setMessage('');
    try {
      await action();
      setMessage(success);
      setRevision(value => value + 1);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy('');
    }
  }

  async function startWorkflow() {
    await runAction('workflow', async () => {
      const response = await postJson<{ run_id: string; result?: { proposed_actions?: { proposal_id: string }[] } }>(
        `${base}/workflow-runs`, { retrieval_mode: 'none' },
      );
      const proposalId = response.result?.proposed_actions?.[0]?.proposal_id;
      if (proposalId) setSelectedProposalId(proposalId);
    }, 'Workflow run completed.');
  }

  async function resumeWorkflow(runId: string) {
    await runAction(`resume:${runId}`, async () => {
      const response = await postJson<{ run_id: string }>(`/workflow-runs/${segment(runId)}/resume`);
      setMessage(`Workflow run ${response.run_id} resumed.`);
    }, 'Workflow run resumed.');
  }

  async function submitDecision() {
    if (!selectedProposalId) return;
    await runAction('decision', () => postJson(`/proposals/${segment(selectedProposalId)}/decision`, {
      decision,
      reason: reason.trim() || null,
      actor: session.actor,
    }), `Proposal ${decision}.`);
  }

  async function executeProposal() {
    if (!selectedProposalId) return;
    await runAction('execute', () => postJson(`/proposals/${segment(selectedProposalId)}/execute`), 'Execution recorded.');
  }

  const workflowItems = runs.data?.items ?? [];
  const proposalItems = proposals.data?.items ?? [];
  const selectedProposal = detail.data?.proposal ??
    proposalItems.find(item => item.proposal_id === selectedProposalId);
  const auditItems = audit.data?.items ?? [];

  return <section className="panel case-operations" aria-label="Workflow and response controls">
    <div className="panel-heading">
      <h2>Workflow, approvals & audit</h2>
      <div className="inline-actions">
        {canAnalyze && <button className="primary" onClick={startWorkflow} disabled={busy !== ''}>
          {busy === 'workflow' ? 'Running…' : 'Run workflow'}
        </button>}
        {!canAnalyze && <Pill>{session.role === 'viewer' ? 'Viewer read-only · analyst role required' : 'Analyst role required to run or decide'}</Pill>}
      </div>
    </div>
    <div className="subtabs" role="tablist" aria-label="Case operations sections">
      <button role="tab" aria-selected={tab === 'workflow'} onClick={() => setTab('workflow')}>Workflow & proposals</button>
      <button role="tab" aria-selected={tab === 'audit'} onClick={() => setTab('audit')}>Case audit ({auditItems.length})</button>
    </div>
    {error && <Notice error>{error}</Notice>}
    {message && <Notice>{message}</Notice>}
    {tab === 'workflow' ? <>
      <div className="ops-grid">
        <div>
          <h3>Workflow runs</h3>
          {runs.error ? <Notice error>{runs.error}</Notice> : workflowItems.length === 0
            ? <Notice>No workflow runs for this case yet.</Notice>
            : <ul className="compact-list">{workflowItems.map(run => <li key={run.run_id}>
              <div>
                <Link className="text-link mono" to={`/llmops/${segment(run.run_id)}`}>{run.run_id}</Link>
                <span className="quiet"> · {stamp(run.created_at)}</span>
              </div>
              <div className="inline-actions">
                <Pill tone={run.status === 'completed' ? 'verified' : 'attention'}>{run.status}</Pill>
                {canAnalyze && run.status !== 'completed' && <button className="secondary" onClick={() => resumeWorkflow(run.run_id)}
                  disabled={busy !== ''}>{busy === `resume:${run.run_id}` ? 'Resuming…' : 'Resume'}</button>}
              </div>
            </li>)}</ul>}
        </div>
        <div>
          <h3>Action proposals</h3>
          {proposals.error ? <Notice error>{proposals.error}</Notice> : proposalItems.length === 0
            ? <Notice>No action proposals have been generated.</Notice>
            : <ul className="compact-list">{proposalItems.map(proposal => <li key={proposal.proposal_id}>
              <button className={proposal.proposal_id === selectedProposalId ? 'proposal-row selected' : 'proposal-row'}
                onClick={() => setSelectedProposalId(proposal.proposal_id)}>
                <span><strong>{proposal.action_type}</strong> · {proposal.target}</span>
                <Pill tone={proposal.status === 'approved' || proposal.status === 'executed' ? 'verified'
                  : proposal.status === 'rejected' ? 'attention' : ''}>{proposal.status}</Pill>
              </button>
            </li>)}</ul>}
        </div>
      </div>
      {selectedProposal && <div className="proposal-detail">
        <div className="panel-heading">
          <h3>Proposal {selectedProposal.proposal_id}</h3>
          <div className="inline-actions">
            <Pill tone={selectedProposal.proposal_hash_valid ? 'verified' : 'attention'}>
              {selectedProposal.proposal_hash_valid ? 'Canonical hash valid' : 'Hash mismatch'}
            </Pill>
            <Link className="text-link" to={`/llmops/${segment(selectedProposal.run_id ?? '')}`}>Open LLMOps run</Link>
          </div>
        </div>
        <dl className="metadata">
          <div><dt>Action</dt><dd>{selectedProposal.action_type}</dd></div>
          <div><dt>Target</dt><dd>{selectedProposal.target}</dd></div>
          <div><dt>Risk</dt><dd>{selectedProposal.risk}</dd></div>
          <div><dt>Status</dt><dd>{selectedProposal.status}</dd></div>
          <div><dt>Proposal SHA-256</dt><dd className="mono hash-wrap">{selectedProposal.proposal_sha256}</dd></div>
          <div><dt>Evidence</dt><dd>{selectedProposal.evidence_ids.join(', ') || '—'}</dd></div>
        </dl>
        <p className="quiet">{selectedProposal.rationale}</p>
        <JsonBlock value={selectedProposal.parameters} label="Proposal parameters" />
        <h4>Approval decisions</h4>
        {detail.data?.approvals.length ? <ul className="compact-list">{detail.data.approvals.map((item, index) => <li key={index}>
          <span><strong>{item.decision}</strong> by {item.actor} · {stamp(item.timestamp)}</span>
          <span className="quiet">{item.reason || 'No reason provided'}</span>
        </li>)}</ul> : <Notice>No approval decision recorded.</Notice>}
        {canAnalyze && selectedProposal.status === 'proposed' && detail.data?.proposal.proposal_hash_valid && <>
          <div className="decision-form">
            <label>Decision
              <select value={decision} onChange={event => setDecision(event.target.value as 'approved' | 'rejected')}>
                <option value="approved">approved</option>
                <option value="rejected">rejected</option>
              </select>
            </label>
            <label>Reason (optional)
              <input value={reason} maxLength={500} onChange={event => setReason(event.target.value)}
                placeholder="Decision rationale" />
            </label>
            <button className="primary" onClick={submitDecision} disabled={busy !== ''}>
              {busy === 'decision' ? 'Recording…' : `Record ${decision}`}
            </button>
          </div>
          <p className="quiet">Decisions are recorded as {session.actor}. Execution is a separate admin step; proposals never auto-execute.</p>
        </>}
        <h4>Execution receipts</h4>
        {detail.data?.receipts.length ? <ul className="compact-list">{detail.data.receipts.map((receipt, index) => <li key={index}>
          <span><strong>{receipt.status}</strong> · {receipt.outcome}</span>
          <span className="quiet">{stamp(receipt.timestamp)} · {receipt.verification_refs.join(', ') || 'no verification refs'}</span>
        </li>)}</ul> : <Notice>No execution receipt.</Notice>}
        {canAdmin && selectedProposal.status === 'approved' && !detail.data?.receipts.length &&
          <div className="inline-actions">
            <button className="primary" onClick={executeProposal} disabled={busy !== ''}>
              {busy === 'execute' ? 'Executing…' : 'Execute allow-listed sandbox no-op'}
            </button>
            <span className="quiet">Admin-only controlled execution; only sandbox_noop is allow-listed.</span>
          </div>}
        {!canAdmin && selectedProposal.status === 'approved' && !detail.data?.receipts.length &&
          <Pill>Admin role required to execute</Pill>}
      </div>}
    </> : <div>
      {audit.error ? <Notice error>{audit.error}</Notice> : auditItems.length === 0
        ? <Notice>No audit events for this case yet.</Notice>
        : <ul className="audit-list">{auditItems.map(event => <li key={event.event_id}>
          <div className="audit-head">
            <span className="mono audit-type">{event.event_type}</span>
            <time dateTime={event.timestamp}>{stamp(event.timestamp)}</time>
          </div>
          <div className="quiet">
            {event.run_id && <>run <Link className="text-link mono" to={`/llmops/${segment(event.run_id)}`}>{event.run_id}</Link> · </>}
            {event.payload_ref || 'no payload ref'}
          </div>
          {event.payload && <JsonBlock value={event.payload} label="Event payload" />}
        </li>)}</ul>}
    </div>}
  </section>;
}

function coverageNote(coverage: SourceCoverage | null): string {
  if (!coverage?.status) return '';
  const observed = coverage.observed_kinds?.length ? coverage.observed_kinds.join(', ') : 'none';
  const missing = coverage.unobserved_session_kinds?.length
    ? ` Missing session kinds: ${coverage.unobserved_session_kinds.join(', ')}.` : '';
  return `Detection coverage: ${coverage.status.replaceAll('_', ' ')}. Observed telemetry: ${observed}.${missing} A zero-alert count does not establish benign traffic.`;
}

function SourceDetails({ source, compact = false }: { source?: SourceSummary | null; compact?: boolean }) {
  if (!source) return null;
  const stageTone = source.state === 'error' || source.state === 'unprocessed' ? 'attention' : 'verified';
  const coverage = coverageNote(source.coverage);
  return <div className={compact ? 'source-details compact' : 'source-details'}>
    <div className="source-details-head">
      <Pill>{source.lab_label}</Pill>
      <span className="mono">{source.run_id}</span>
      <Pill tone={stageTone}>{source.stage}</Pill>
      {source.kind === 'detection' && <Pill tone="attention">detection only</Pill>}
    </div>
    <p className="quiet source-counts">
      {source.events != null && <>{source.events.toLocaleString()} events · </>}
      {source.alerts} alerts · {source.observations} observations
      {source.adapter && <> · adapter {source.adapter}</>}
    </p>
    {!compact && source.error && <Notice error>{source.error}</Notice>}
    {!compact && source.state === 'unprocessed' && <Notice>
      This run is {source.stage === 'raw' ? 'captured' : 'normalized'} but has not been detected or reviewed yet.
      No alerts can be reviewed from it until pipeline preparation is run for this run.
    </Notice>}
    {!compact && coverage && source.coverage?.status !== 'evaluated' && <Notice>{coverage}</Notice>}
    {!compact && source.kind === 'detection' && !source.error && <p className="quiet">
      Showing detection output without a reviewed finding bundle.
    </p>}
  </div>;
}

function SourceCatalogOverview({ kind, sources }: { kind: string; sources: SourceSummary[] }) {
  if (!sources.length) return <Notice>No telemetry sources were discovered under the configured data root.</Notice>;
  return <section className="panel source-overview" aria-label="Discovered telemetry sources">
    <div className="panel-heading">
      <h2>Discovered sources</h2>
      <span className="quiet">{sources.length} runs · choose one in the queue selector</span>
    </div>
    <div className="source-card-grid">{sources.map(source => <button type="button" key={source.source_id}
      className="source-card" onClick={() => navigate(`/${kind}?source=${segment(source.source_id)}`)}>
      <span className="source-card-head">
        <strong>{source.lab_label}</strong>
        <Pill tone={source.state === 'error' || source.state === 'unprocessed' ? 'attention' : 'verified'}>{source.stage}</Pill>
      </span>
      <span className="mono source-card-run">{source.run_id}</span>
      <span className="quiet">{source.alerts} alerts · {source.observations} observations
        {source.events != null && <> · {source.events.toLocaleString()} events</>}</span>
      {source.coverage?.status && source.coverage.status !== 'evaluated' &&
        <span className="source-coverage-warning">{source.coverage.status.replaceAll('_', ' ')}</span>}
      {source.state === 'unprocessed' && <span className="quiet">Not detected/reviewed yet</span>}
      {source.error && <span className="source-coverage-warning">{source.error}</span>}
    </button>)}</div>
  </section>;
}

function Review({ detail, kind, itemId, shadow }: {
  detail: Detail; kind: string; itemId: string; shadow: boolean;
}) {
  const session = useSession();
  const [selected, setSelected] = useState<string | null>(null);
  const [opening, setOpening] = useState(false);
  const [error, setError] = useState('');
  const trigger = useRef<HTMLButtonElement | null>(null);
  const { alert, investigation } = detail;
  const observation = kind === 'observations';
  const reviewLabel = kind === 'cases' ? 'Case review' : observation ? 'Observation' : 'Alert review';
  const shown = new Set(investigation?.timeline.map(row => row.event_id));
  const remaining = alert.evidence_ids.filter(id => !shown.has(id));
  function close() {
    setSelected(null);
    trigger.current?.focus();
  }
  const sourceQuery = kind !== 'cases' && alert.source_id
    ? `?source=${segment(alert.source_id)}` : '';
  async function open() {
    setOpening(true);
    setError('');
    try {
      const data = await postJson<{ case_id: string }>(`/alerts/${segment(itemId)}/case${sourceQuery}`);
      navigate(`/cases/${segment(data.case_id)}`);
    } catch (e) {
      setError((e as Error).message);
    } finally { setOpening(false); }
  }
  function citation(id: string, label: string) {
    return <button className="citation" aria-expanded={selected === id} onClick={event => {
      trigger.current = event.currentTarget;
      setSelected(id);
    }}>{label} <span aria-hidden="true">↗</span></button>;
  }
  return <div className={selected ? 'review-grid with-evidence' : 'review-grid'}>
    <section className="review" aria-label={reviewLabel}>
      <header className="review-header">
        <div>
          <p className="eyebrow">{reviewLabel}</p>
          <h1>{title(alert.rule_id)}</h1>
        </div>
        <div className="inline-actions">
          {kind === 'alerts' && shadow && <Pill>Shadow alert</Pill>}
          {kind === 'alerts' && !shadow && (detail.case_id
            ? <Link className="primary" to={`/cases/${segment(detail.case_id)}`}>View case</Link>
            : session.permissions.analyze
              ? <button className="primary" onClick={open} disabled={opening}>{opening ? 'Opening…' : 'Open case'}</button>
              : <Pill>Analyst role required to open a case</Pill>)}
          {kind === 'cases' && <Pill tone="verified">Saved case</Pill>}
          {observation && <Pill>Below alert threshold</Pill>}
        </div>
      </header>
      {error && <Notice error>{error}</Notice>}
      <dl className="metadata">
        <div><dt>Account</dt><dd>{alert.username}</dd></div>
        <div><dt>Host</dt><dd>{alert.host}</dd></div>
        <div><dt>Source IP</dt><dd>{alert.source_ip || 'Unavailable'}</dd></div>
        <div><dt>Triggered (UTC)</dt><dd>{stamp(alert.triggered_at)}</dd></div>
        {alert.source_label && <div><dt>Source</dt><dd>{alert.source_label}</dd></div>}
      </dl>
      {detail.source && <div className="review-source"><SourceDetails source={detail.source} compact /></div>}
      {detail.created_at && <p className="case-id mono">Case {detail.case_id} · Opened {stamp(detail.created_at)}</p>}
      <div className="cross-links" aria-label="Explore related entities">
        <span className="quiet">Explore related entities:</span>
        <Link className="text-link" to={`/knowledge?q=${segment(alert.username)}&scope=observed`}>Knowledge Graph search “{alert.username}”</Link>
        <Link className="text-link" to="/graph-intelligence?scope=observed">Graph Intelligence</Link>
        {detail.case_id && <Link className="text-link" to="/llmops">LLMOps & audit</Link>}
      </div>
      <section className="panel">
        <div className="panel-heading">
          <h2>{observation ? 'Detected signal' : 'Finding'}</h2>
          {investigation && <Pill tone={investigation.status === 'confirmed' ? 'verified' : 'attention'}>
            {investigation.status === 'confirmed' ? 'Rule confirmed' : 'Insufficient evidence'}
          </Pill>}
        </div>
        {observation ? <>
          <p>{alert.summary}</p>
          <p>Evidence score {alert.risk_score} · Alert threshold {alert.alert_threshold}</p>
          {alert.limitation && <p>{alert.limitation}</p>}
        </> : investigation ? <p>{investigation.finding}</p>
          : <Notice>No saved finding is available for this alert.</Notice>}
      </section>
      {kind === 'cases' && <SlmPanel caseId={itemId} readOnly={shadow} citation={citation} />}
      {kind === 'cases' && <CaseOperations caseId={itemId} />}
      <section className="panel">
        <div className="panel-heading"><h2>{observation ? 'Cited evidence' : 'Evidence timeline'}</h2>
          <span className="quiet">{observation ? `${alert.evidence_ids.length} cited records`
            : `${investigation?.timeline.length ?? 0} verified records`}
          </span>
        </div>
        {observation ? <ul className="observation-evidence">
          {alert.evidence_ids.map((id, i) => <li key={id}>
            {citation(id, id === alert.anchor_event_id ? 'Sign-in record' :
              id === alert.trigger_event_id ? 'Fingerprint change record' : `Related record ${i + 1}`)}
          </li>)}
        </ul> : investigation?.timeline.length ? <ol className="timeline">
          {investigation.timeline.map(row => <li key={row.event_id}>
            <time dateTime={row.timestamp} title={stamp(row.timestamp)}>{shortTime(row.timestamp)} UTC</time>
            <span className={`dot ${row.outcome === 'success' ? 'success' : ''}`} aria-hidden="true" />
            {citation(row.event_id, timelineLabel(row))}
          </li>)}
        </ol> : <Notice>No verified records are available.</Notice>}
        {!observation && remaining.length > 0 && <div className="gaps"><h3>Other cited records</h3><ul>
          {remaining.map(id => <li key={id}>
            {citation(id, id)}
            <Pill tone="attention">{investigation?.missing_evidence_ids.includes(id) ? 'Missing event' :
              investigation?.unverified_evidence_ids.includes(id) ? 'Unverified' : 'Cited'}</Pill>
          </li>)}
        </ul></div>}
      </section>
      {investigation?.limitations.length ? <section className="panel limitations">
        <h2>Limitations</h2><ul>{investigation.limitations.map((text, i) => <li key={i}>{text}</li>)}</ul>
      </section> : null}
    </section>
    {selected && <EvidenceDrawer eventId={selected} close={close}
      url={`/${kind}/${segment(itemId)}/evidence/${segment(selected)}${sourceQuery}`} />}
  </div>;
}

function Queue({ kind, itemId, currentSource, refresh, source, onSourceChange, sources, catalogMode,
  selectedSource, sourcesError }: {
  kind: string; itemId: string; currentSource: string; refresh: number; source: string;
  onSourceChange: (source: string) => void; sources: SourceSummary[]; catalogMode: boolean;
  selectedSource: SourceSummary | null; sourcesError?: string;
}) {
  const [query, setQuery] = useState('');
  const [page, setPage] = useState(0);
  useEffect(() => { setPage(0); }, [source, kind]);
  const sourceParam = catalogMode && source ? `&source=${segment(source)}` : '';
  const result = useResource<Page<Alert | Case>>(
    `/${kind}?offset=${page * PAGE_SIZE}&limit=${PAGE_SIZE}${kind === 'alerts' ? '&q=' + segment(query) : ''}${sourceParam}`,
    refresh,
  );
  const name = queueNames[kind] ?? 'Alerts';
  let emptyText = kind === 'alerts' ? 'No alerts in this capture.'
    : kind === 'observations' ? 'No observations in this capture.' : 'No saved cases yet.';
  if (query) emptyText = 'No matching alerts.';
  else if (selectedSource) {
    if (selectedSource.state === 'error') emptyText = selectedSource.error || 'This source could not be loaded.';
    else if (selectedSource.state === 'unprocessed') emptyText = 'This source has no processed alerts yet.';
    else if (kind === 'alerts' && selectedSource.alerts === 0) emptyText = 'No alerts in this source.';
    else if (kind === 'observations' && selectedSource.observations === 0) emptyText = 'No observations in this source.';
    else if (kind === 'cases') emptyText = 'No saved cases for this source.';
  } else if (catalogMode) {
    emptyText = kind === 'cases' ? 'No saved cases yet.'
      : kind === 'alerts' ? 'No alerts across the configured sources.'
        : 'No observations across the configured sources.';
  }
  return <aside className="queue" aria-label={name}>
    <div className="queue-heading"><h2>{name}</h2>
      {result.data && <span className="count" aria-label={`${result.data.total} results`}>{result.data.total}</span>}
    </div>
    {catalogMode && <label className="source-select"><span>Lab / source</span>
      <select value={source} onChange={event => onSourceChange(event.target.value)} aria-label="Filter by lab source">
        <option value="">All sources ({sources.length})</option>
        {sources.map(item => <option key={item.source_id} value={item.source_id}>
          {item.label} · {item.state === 'error' ? 'error' : item.state === 'unprocessed'
            ? item.stage : `${item.alerts} alerts`}
        </option>)}
      </select>
    </label>}
    {catalogMode && sourcesError && <Notice error>{sourcesError}</Notice>}
    {catalogMode && selectedSource && <SourceDetails source={selectedSource} compact />}
    {kind === 'alerts' && <label className="search"><span>Filter alerts</span>
      <input type="search" placeholder="Account, host, or IP" maxLength={128} value={query}
        onChange={e => { setQuery(e.target.value); setPage(0); }} />
    </label>}
    {result.error ? <Notice error>{result.error}</Notice> : !result.data ? <Notice>Loading {kind}…</Notice> :
      result.data.items.length === 0 ? <Notice>{emptyText}</Notice> :
      <ul className="queue-list">{result.data.items.map(item => {
        const alert = 'case_id' in item ? item.alert : item;
        const id = 'case_id' in item ? item.case_id : alert.alert_id;
        const itemSource = kind !== 'cases' && alert.source_id ? alert.source_id : '';
        const link = `/${kind}/${segment(id)}${itemSource ? `?source=${segment(itemSource)}` : ''}`;
        const sourceLabel = alert.source_label || ('source' in item ? item.source?.label : undefined);
        return <li key={`${itemSource}:${id}`}><Link to={link} className="queue-item"
          current={id === itemId && (kind === 'cases' || !currentSource || !itemSource || currentSource === itemSource)
            ? 'location' : undefined}>
          <strong>{title(alert.rule_id)}</strong>
          <span>{alert.username} · {alert.host}</span>
          {sourceLabel && <span className="source-line">{sourceLabel}</span>}
          <time dateTime={alert.triggered_at}>{alert.triggered_at.slice(0, 10)} · {shortTime(alert.triggered_at)} UTC</time>
        </Link></li>;
      })}</ul>}
    {result.data?.unavailable_sources?.length ? <Notice error>
      Some sources could not be loaded: {result.data.unavailable_sources.map(item => `${item.source_id} (${item.error})`).join('; ')}
    </Notice> : null}
    {result.data && (page > 0 || result.data.total > PAGE_SIZE) && <nav className="pagination" aria-label="Queue pages">
      <button onClick={() => setPage(page - 1)} disabled={page === 0}>Previous</button>
      <button onClick={() => setPage(page + 1)} disabled={(page + 1) * PAGE_SIZE >= result.data.total}>Next</button>
    </nav>}
  </aside>;
}

export function CasesView({ kind, itemId, feedStatus, shadow }: {
  kind: string;
  itemId: string;
  feedStatus?: FeedStatus;
  shadow: boolean;
}) {
  const location = useLocation();
  const source = new URLSearchParams(location.search).get('source') || '';
  const refresh = shadow && kind !== 'cases' ? 3000 : 0;
  const sourcesResult = useResource<SourcesResponse>('/sources');
  const catalogMode = feedStatus?.mode === 'sources' || sourcesResult.data?.mode === 'sources';
  const sources = catalogMode ? (sourcesResult.data?.items ?? []) : [];
  const selectedSource = sources.find(item => item.source_id === source) ?? null;
  const detailUrl = itemId
    ? `/${kind}/${segment(itemId)}${kind !== 'cases' && source ? `?source=${segment(source)}` : ''}`
    : null;
  const detail = useResource<Detail>(detailUrl, refresh);
  const headline = kind === 'alerts' ? 'Alert review' : kind === 'observations' ? 'Observations' : 'Saved cases';
  function changeSource(next: string) {
    navigate(`/${kind}${next ? `?source=${segment(next)}` : ''}`);
  }
  return <div className="workspace">
    <Queue kind={kind} itemId={itemId} currentSource={source} refresh={refresh} key={kind}
      source={source} onSourceChange={changeSource} sources={sources} catalogMode={catalogMode}
      selectedSource={selectedSource} sourcesError={sourcesResult.error} />
    <main id="review" tabIndex={-1}>
      <nav className="case-subnav" aria-label="Cases workspace views">
        <Link to="/alerts" current={kind === 'alerts' ? 'page' : undefined}>Alerts</Link>
        <Link to="/observations" current={kind === 'observations' ? 'page' : undefined}>Observations</Link>
        <Link to="/cases" current={kind === 'cases' ? 'page' : undefined}>Saved cases</Link>
        {shadow && <span className="quiet">Shadow feed · {feedStatus?.events ?? 0} events</span>}
        {catalogMode && <span className="quiet">{sources.length} sources · {feedStatus?.alerts ?? 0} alerts · {feedStatus?.observations ?? 0} observations</span>}
      </nav>
      {!itemId ? <div className="empty">
        <p className="eyebrow">Cases workspace</p>
        <h1>{headline}</h1>
        <p>{kind === 'alerts' ? 'Select an alert to review its finding and evidence.'
          : kind === 'observations' ? 'Select an observation to inspect the signal and its cited records.'
            : 'Select a case to reopen the saved investigation, workflow proposals, receipts, and audit trail.'}</p>
        {catalogMode && selectedSource && <SourceDetails source={selectedSource} />}
        {catalogMode && !selectedSource && <SourceCatalogOverview kind={kind} sources={sources} />}
        {kind === 'alerts' && <p><Link to="/observations" className="text-link">View observations</Link> for signals below the alert threshold.</p>}
        <div className="cross-links">
          <span className="quiet">Continue analysis:</span>
          <Link to="/knowledge" className="text-link">Knowledge Graph</Link>
          <Link to="/graph-intelligence" className="text-link">Graph Intelligence</Link>
          <Link to="/llmops" className="text-link">LLMOps & Audit</Link>
          <Link to="/serving" className="text-link">Inference profiles</Link>
        </div>
      </div> : detail.error ? <Notice error>{detail.error}</Notice> : detail.data
        ? <Review detail={detail.data} itemId={itemId} kind={kind} shadow={shadow} key={kind + itemId + source} />
        : <Notice>Loading review…</Notice>}
    </main>
  </div>;
}

