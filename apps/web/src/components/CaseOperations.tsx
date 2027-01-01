import { useEffect, useState, type ReactNode } from 'react';
import { useResource } from '../api';
import { JsonBlock, Notice, Pill, postJson } from '../components';
import { Link, useSession } from '../router';
import { segment, stamp } from '../types';

type WorkflowRun = {
  run_id: string;
  case_id: string;
  created_at: string;
  status: string;
  config: Record<string, unknown>;
  result: Record<string, unknown>;
};
type Proposal = {
  proposal_id: string;
  case_id: string;
  run_id: string | null;
  created_at: string;
  action_type: string;
  target: string;
  parameters: Record<string, unknown>;
  evidence_ids: string[];
  rationale: string;
  risk: string;
  status: string;
  proposal_sha256: string;
  proposal_version: number;
  proposal_hash_valid: boolean;
};
type Approval = {
  proposal_id: string;
  decision: string;
  actor: string;
  timestamp: string;
  reason: string | null;
  proposal_sha256: string;
};
type Receipt = {
  proposal_id: string;
  status: string;
  outcome: string;
  verification_refs: string[];
  timestamp: string;
  proposal_sha256: string;
  idempotency_key: string;
};
type ProposalDetail = { proposal: Proposal; approvals: Approval[]; receipts: Receipt[] };
type AuditEvent = {
  event_id: string;
  run_id: string | null;
  case_id: string | null;
  event_type: string;
  payload_ref: string | null;
  timestamp: string;
  payload: Record<string, unknown>;
};

function Checkpoints({ id }: { id: string }) {
  const [open, setOpen] = useState(false);
  const steps = useResource<{ items: { checkpoint_id: string; node: string; status: string; created_at: string }[] }>(
    open ? '/workflow-runs/' + segment(id) + '/checkpoints' : null,
  );
  return (
    <details onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary>Execution checkpoints</summary>
      {steps.error ? (
        <Notice error>{steps.error}</Notice>
      ) : !steps.data ? (
        <Notice>Loading checkpoints…</Notice>
      ) : !steps.data.items.length ? (
        <Notice>No checkpoints recorded.</Notice>
      ) : (
        <ol className="checkpoint-list">
          {steps.data.items.map((step) => (
            <li key={step.checkpoint_id}>
              <time>{stamp(step.created_at)}</time>
              <strong>{step.node}</strong>
              <Pill>{step.status}</Pill>
              <JsonBlock value={step} label="Checkpoint metadata" />
            </li>
          ))}
        </ol>
      )}
    </details>
  );
}

export function CaseOperations({
  caseId,
  tab,
  citation,
}: {
  caseId: string;
  tab: string;
  citation: (id: string, label: string) => ReactNode;
}) {
  const session = useSession();
  const canAnalyze = session.permissions.analyze;
  const canAdmin = session.permissions.admin;
  const [revision, setRevision] = useState(0);

  const [selectedProposalId, setSelectedProposalId] = useState('');
  const [decision, setDecision] = useState<'approved' | 'rejected' | ''>('');
  useEffect(() => setDecision(''), [selectedProposalId]);
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');
  const [message, setMessage] = useState('');
  const base = `/cases/${segment(caseId)}`;
  const runs = useResource<{ items: WorkflowRun[] }>(`${base}/workflow-runs`, 0, revision);
  const proposals = useResource<{ items: Proposal[] }>(`${base}/proposals`, 0, revision);
  const audit = useResource<{ items: AuditEvent[] }>(`${base}/audit-events`, 0, revision);
  const detail = useResource<ProposalDetail>(
    selectedProposalId ? `/proposals/${segment(selectedProposalId)}` : null,
    0,
    revision,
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
      setRevision((value) => value + 1);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy('');
    }
  }

  async function startWorkflow() {
    await runAction(
      'workflow',
      async () => {
        const response = await postJson<{ run_id: string; result?: { proposed_actions?: { proposal_id: string }[] } }>(
          `${base}/workflow-runs`,
          { retrieval_mode: 'none' },
        );
        const proposalId = response.result?.proposed_actions?.[0]?.proposal_id;
        if (proposalId) {
          setReason('');
          setSelectedProposalId(proposalId);
        }
      },
      'Workflow request recorded. Check the run status below.',
    );
  }

  async function resumeWorkflow(runId: string) {
    await runAction(
      `resume:${runId}`,
      async () => {
        await postJson(`/workflow-runs/${segment(runId)}/resume`);
      },
      'Workflow run resumed.',
    );
  }

  async function submitDecision() {
    if (
      !decision ||
      !selectedProposalId ||
      !window.confirm(
        'Record ' + decision + ' for ' + selectedProposal?.action_type + ' on ' + selectedProposal?.target + '?',
      )
    )
      return;
    await runAction(
      'decision',
      () =>
        postJson(`/proposals/${segment(selectedProposalId)}/decision`, {
          decision,
          reason: reason.trim() || null,
          actor: session.actor,
        }),
      `Proposal ${decision}.`,
    );
  }

  async function executeProposal() {
    if (!selectedProposalId || !window.confirm('Execute sandbox no-op for ' + selectedProposal?.target + '?')) return;
    await runAction(
      'execute',
      () => postJson(`/proposals/${segment(selectedProposalId)}/execute`),
      'Execution recorded.',
    );
  }

  const workflowItems = runs.data?.items ?? [];
  const proposalItems = proposals.data?.items ?? [];
  const selectedProposal = detail.data?.proposal;
  const auditItems = audit.data?.items ?? [];

  return (
    <section className="panel case-operations" aria-label="Workflow and response controls">
      <div className="panel-heading">
        <h2>{tab}</h2>
        <div className="inline-actions">
          {tab === 'Workflow' && canAnalyze && (
            <button className="primary" onClick={startWorkflow} disabled={busy !== ''}>
              {busy === 'workflow' ? 'Running…' : 'Run workflow'}
            </button>
          )}
          {!canAnalyze && (
            <Pill>
              {session.role === 'viewer'
                ? 'Viewer read-only · analyst role required'
                : 'Analyst role required to run or decide'}
            </Pill>
          )}
        </div>
      </div>
      {error && <Notice error>{error}</Notice>}
      {message && <Notice>{message}</Notice>}
      {tab !== 'Audit' ? (
        <>
          <div className="ops-grid">
            {tab === 'Workflow' ? (
              <div>
                {runs.error ? (
                  <Notice error>{runs.error}</Notice>
                ) : !runs.data ? (
                  <Notice>Loading workflows…</Notice>
                ) : workflowItems.length === 0 ? (
                  <Notice>No workflow runs for this case yet.</Notice>
                ) : (
                  <ul className="compact-list">
                    {workflowItems.map((run) => (
                      <li key={run.run_id}>
                        <div>
                          <Link className="text-link mono" to={`/llmops/${segment(run.run_id)}`}>
                            {run.run_id}
                          </Link>
                          <span className="quiet"> · {stamp(run.created_at)}</span>
                        </div>
                        <div className="inline-actions">
                          <Pill tone={run.status === 'completed' ? 'verified' : 'attention'}>{run.status}</Pill>
                          {canAnalyze && run.status !== 'completed' && (
                            <button
                              className="secondary"
                              onClick={() => resumeWorkflow(run.run_id)}
                              disabled={busy !== ''}
                            >
                              {busy === `resume:${run.run_id}` ? 'Resuming…' : 'Resume'}
                            </button>
                          )}
                        </div>
                        <Checkpoints id={run.run_id} />
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            ) : (
              <div>
                <h3>Action proposals</h3>
                {proposals.error ? (
                  <Notice error>{proposals.error}</Notice>
                ) : !proposals.data ? (
                  <Notice>Loading proposals…</Notice>
                ) : proposalItems.length === 0 ? (
                  <Notice>No action proposals have been generated.</Notice>
                ) : (
                  <ul className="compact-list">
                    {proposalItems.map((proposal) => (
                      <li key={proposal.proposal_id}>
                        <button
                          className={
                            proposal.proposal_id === selectedProposalId ? 'proposal-row selected' : 'proposal-row'
                          }
                          disabled={!!busy}
                          onClick={() => {
                            setReason('');
                            setMessage('');
                            setSelectedProposalId(proposal.proposal_id);
                          }}
                        >
                          <span>
                            <strong>{proposal.action_type}</strong> · {proposal.target}
                          </span>
                          <Pill
                            tone={
                              proposal.status === 'approved' || proposal.status === 'executed'
                                ? 'verified'
                                : proposal.status === 'rejected'
                                  ? 'attention'
                                  : ''
                            }
                          >
                            {proposal.status}
                          </Pill>
                        </button>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}
          </div>
          {detail.error && <Notice error>{detail.error}</Notice>}
          {tab === 'Response' && selectedProposalId && !detail.error && !selectedProposal && (
            <Notice>Loading proposal…</Notice>
          )}
          {tab === 'Response' && selectedProposal && (
            <div className="proposal-detail">
              <div className="panel-heading">
                <h3>Proposal {selectedProposal.proposal_id}</h3>
                <div className="inline-actions">
                  <Pill tone={selectedProposal.proposal_hash_valid ? 'verified' : 'attention'}>
                    {selectedProposal.proposal_hash_valid ? 'Canonical hash valid' : 'Hash mismatch'}
                  </Pill>
                  <Link className="text-link" to={`/llmops/${segment(selectedProposal.run_id ?? '')}`}>
                    Open LLMOps run
                  </Link>
                </div>
              </div>
              <dl className="metadata">
                <div>
                  <dt>Action</dt>
                  <dd>{selectedProposal.action_type}</dd>
                </div>
                <div>
                  <dt>Target</dt>
                  <dd>{selectedProposal.target}</dd>
                </div>
                <div>
                  <dt>Risk</dt>
                  <dd>{selectedProposal.risk}</dd>
                </div>
                <div>
                  <dt>Status</dt>
                  <dd>{selectedProposal.status}</dd>
                </div>
                <div>
                  <dt>Proposal SHA-256</dt>
                  <dd className="mono hash-wrap">{selectedProposal.proposal_sha256}</dd>
                </div>
                <div>
                  <dt>Evidence</dt>
                  <dd>
                    {selectedProposal.evidence_ids.length
                      ? selectedProposal.evidence_ids.map((id) => <span key={id}>{citation(id, id)}</span>)
                      : '—'}
                  </dd>
                </div>
              </dl>
              <p className="quiet">{selectedProposal.rationale}</p>
              <JsonBlock value={selectedProposal.parameters} label="Proposal parameters" />
              <h4>Approval decisions</h4>
              {detail.data?.approvals.length ? (
                <ul className="compact-list">
                  {detail.data.approvals.map((item, index) => (
                    <li key={index}>
                      <span>
                        <strong>{item.decision}</strong> by {item.actor} · {stamp(item.timestamp)}
                      </span>
                      <span className="quiet">{item.reason || 'No reason provided'}</span>
                    </li>
                  ))}
                </ul>
              ) : (
                <Notice>No approval decision recorded.</Notice>
              )}
              {canAnalyze && selectedProposal.status === 'proposed' && detail.data?.proposal.proposal_hash_valid && (
                <>
                  <div className="decision-form">
                    <label>
                      Decision
                      <select
                        value={decision}
                        onChange={(event) => setDecision(event.target.value as 'approved' | 'rejected')}
                      >
                        <option value="">Choose a decision</option>
                        <option value="approved">Approve</option>
                        <option value="rejected">Reject</option>
                      </select>
                    </label>
                    <label>
                      Reason (optional)
                      <input
                        value={reason}
                        maxLength={500}
                        onChange={(event) => setReason(event.target.value)}
                        placeholder="Decision rationale"
                      />
                    </label>
                    <button className="primary" onClick={submitDecision} disabled={!decision || busy !== ''}>
                      {busy === 'decision'
                        ? 'Recording…'
                        : decision === 'approved'
                          ? 'Record approval'
                          : decision === 'rejected'
                            ? 'Record rejection'
                            : 'Record decision'}
                    </button>
                  </div>
                  <p className="quiet">
                    Decisions are recorded as {session.actor}. Execution is a separate admin step; proposals never
                    auto-execute.
                  </p>
                </>
              )}
              <h4>Execution receipts</h4>
              {detail.data?.receipts.length ? (
                <ul className="compact-list">
                  {detail.data.receipts.map((receipt, index) => (
                    <li key={index}>
                      <span>
                        <strong>{receipt.status}</strong> · {receipt.outcome}
                      </span>
                      <span className="quiet">
                        {stamp(receipt.timestamp)} · {receipt.verification_refs.join(', ') || 'no verification refs'}
                      </span>
                    </li>
                  ))}
                </ul>
              ) : (
                <Notice>No execution receipt.</Notice>
              )}
              {canAdmin &&
                detail.data?.proposal.proposal_hash_valid &&
                selectedProposal.status === 'approved' &&
                !detail.data?.receipts.length && (
                  <div className="inline-actions">
                    <button className="primary" onClick={executeProposal} disabled={busy !== ''}>
                      {busy === 'execute' ? 'Executing…' : 'Execute allow-listed sandbox no-op'}
                    </button>
                    <span className="quiet">Admin-only controlled execution; only sandbox_noop is allow-listed.</span>
                  </div>
                )}
              {!canAdmin && selectedProposal.status === 'approved' && !detail.data?.receipts.length && (
                <Pill>Admin role required to execute</Pill>
              )}
            </div>
          )}
        </>
      ) : (
        <div>
          {audit.error ? (
            <Notice error>{audit.error}</Notice>
          ) : !audit.data ? (
            <Notice>Loading audit history…</Notice>
          ) : auditItems.length === 0 ? (
            <Notice>No audit events for this case yet.</Notice>
          ) : (
            <ul className="audit-list">
              {auditItems.map((event) => (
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
                    {event.payload_ref || 'no payload ref'}
                  </div>
                  {event.payload && <JsonBlock value={event.payload} label="Event payload" />}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </section>
  );
}
