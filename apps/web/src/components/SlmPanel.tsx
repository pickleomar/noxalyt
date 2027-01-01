import { useState, type ReactNode } from 'react';
import { useResource } from '../api';
import { Notice, Pill, postJson } from '../components';
import { Link, useSession } from '../router';
import { segment, stamp } from '../types';

type SlmJob = {
  run_id: string;
  model: string;
  created_at: string;
  state: 'running' | 'complete' | 'failed';
  error: string | null;
  result: {
    decision: {
      verdict: string;
      risk: string;
      claims: { kind: string; text: string; evidence_ids: string[] }[];
      limitations: string[];
      next_step: string;
    };
    metrics: { model: string; source: string; elapsed_s: number; unavailable_evidence_count?: number };
  } | null;
};

export function SlmPanel({
  caseId,
  readOnly,
  citation,
}: {
  caseId: string;
  readOnly: boolean;
  citation: (id: string, label: string) => ReactNode;
}) {
  const session = useSession();
  const route = `/cases/${segment(caseId)}/slm-investigations`;
  const runs = useResource<{ items: SlmJob[] }>(route, 1500);
  const [selectedRun, setSelectedRun] = useState('');
  const [submitted, setSubmitted] = useState<SlmJob | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');
  const items = runs.data?.items ?? [];
  const selected =
    items.find((item) => item.run_id === selectedRun) ?? (submitted?.run_id === selectedRun ? submitted : items[0]);
  const active =
    items.some((item) => item.state === 'running') ||
    (submitted !== null && !items.some((item) => item.run_id === submitted.run_id));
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

  return (
    <section className="panel slm-investigation" aria-label="SLM investigation">
      <div className="panel-heading">
        <h2>SLM investigation</h2>
        {canRun ? (
          <button className="primary" onClick={startInvestigation} disabled={submitting || active}>
            {submitting || active ? 'Investigation running…' : 'Run SLM investigation'}
          </button>
        ) : (
          <Pill>
            {!session.permissions.analyze ? 'Viewer read-only' : readOnly ? 'Read-only case' : 'Analyst role required'}
          </Pill>
        )}
      </div>
      {error && <Notice error>{error}</Notice>}
      {runs.error && <Notice error>{runs.error}</Notice>}
      {items.length > 1 && (
        <label className="slm-history">
          Previous runs
          <select value={selected?.run_id ?? ''} onChange={(event) => setSelectedRun(event.target.value)}>
            {selected && !items.some((item) => item.run_id === selected.run_id) && (
              <option value={selected.run_id}>New investigation</option>
            )}
            {items.map((item) => (
              <option key={item.run_id} value={item.run_id}>
                {stamp(item.created_at)} · {item.model}
              </option>
            ))}
          </select>
        </label>
      )}
      {selected?.state === 'running' && <Notice>Verifying cited records and evaluating the case locally…</Notice>}
      {selected?.state === 'failed' && <Notice error>{selected.error || 'The investigation did not complete.'}</Notice>}
      {decision && (
        <>
          <p className="slm-model-name">
            {selected.result?.metrics.source === 'evidence_guard' ? 'Evidence check' : selected.result?.metrics.model}
            {' · '}
            {selected.result?.metrics.elapsed_s.toFixed(2)} s
            {selected && (
              <Link className="text-link inline-link" to={`/llmops/${segment(selected.run_id)}`}>
                View in LLMOps
              </Link>
            )}
          </p>
          {Boolean(selected.result?.metrics.unavailable_evidence_count) && (
            <Notice>
              {selected.result?.metrics.unavailable_evidence_count} cited records were unavailable to the model.
            </Notice>
          )}
          <dl className="metadata">
            <div>
              <dt>Verdict</dt>
              <dd>{decision.verdict.replaceAll('_', ' ')}</dd>
            </div>
            <div>
              <dt>Risk</dt>
              <dd>{decision.risk}</dd>
            </div>
            <div>
              <dt>Recommended next step</dt>
              <dd>{decision.next_step.replaceAll('_', ' ')}</dd>
            </div>
          </dl>
          {decision.claims.length > 0 && (
            <ul className="observation-evidence">
              {decision.claims.map((claim, i) => (
                <li key={i}>
                  <p>
                    <strong>{claim.kind.replaceAll('_', ' ')}</strong> · {claim.text}
                  </p>
                  {claim.evidence_ids.map((id) => (
                    <span key={id}>{citation(id, `Evidence ${id.slice(0, 12)}…`)}</span>
                  ))}
                </li>
              ))}
            </ul>
          )}
          {decision.limitations.length > 0 && (
            <div className="limitations">
              <h3>Limitations</h3>
              <ul>
                {decision.limitations.map((text, i) => (
                  <li key={i}>{text}</li>
                ))}
              </ul>
            </div>
          )}
        </>
      )}
      {!selected && !runs.error && (
        <p>
          {readOnly
            ? 'Saved investigations are available here when the case has been reviewed.'
            : 'Run an investigation to get an evidence-cited second opinion.'}
        </p>
      )}
    </section>
  );
}
