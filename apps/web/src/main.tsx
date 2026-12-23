import { useEffect, useRef, useState, type MouseEvent, type ReactNode } from 'react';
import { createRoot } from 'react-dom/client';
import './styles.css';

type Alert = {
  alert_id: string; rule_id: string; username: string; host: string;
  source_ip: string; triggered_at: string; evidence_ids: string[];
  summary?: string; limitation?: string; risk_score?: number; alert_threshold?: number;
  anchor_event_id?: string; trigger_event_id?: string;
};
type Finding = {
  status: string; finding: string; limitations: string[];
  timeline: { event_id: string; timestamp: string; outcome: string; event_type?: string }[];
  missing_evidence_ids: string[]; unverified_evidence_ids: string[];
};
type Case = { case_id: string; created_at: string; alert: Alert };
type Detail = { alert: Alert; case_id: string | null; investigation: Finding | null; created_at?: string };
type Evidence = { record: string; raw_ref: { path: string; line: number } };
type Page = { items: (Alert | Case)[]; total: number };
type FeedStatus = { mode: 'saved' | 'shadow'; state: string; evaluated_at?: string;
  events?: number; alerts?: number; observations?: number };
type Result<T> = { data?: T; error?: string };

const titles: Record<string, string> = {
  'ssh-success-after-failures': 'SSH success after failures',
  'web-authenticated-session-client-change': 'Web session client change',
};
const title = (rule: string) => titles[rule] ?? rule.replaceAll('-', ' ');
const timelineLabel = (row: Finding['timeline'][number]) => {
  if (row.event_type === 'http_access') return `Proxy request · ${row.outcome}`;
  if (row.event_type === 'session_user_agent_changed') return 'User-agent fingerprint changed';
  if (row.event_type === 'login_success') return 'Successful sign-in';
  return row.outcome === 'success' ? 'Successful login' : 'Failed login';
};
const stamp = (timestamp: string) => timestamp.replace('T', ' ').replace(/\+00:00$/, 'Z');
const shortTime = (timestamp: string) => stamp(timestamp).slice(11, 19);
const segment = encodeURIComponent;
const PAGE_SIZE = 25;
const queueNames: Record<string, string> = {
  alerts: 'Alerts', observations: 'Observations', cases: 'Cases',
};

async function api<T>(path: string, options?: RequestInit): Promise<T> {
  const response = await fetch('/api' + path, options);
  if (!response.ok) {
    const body = await response.json().catch(() => null);
    throw new Error(typeof body?.detail === 'string' ? body.detail : 'Request failed.');
  }
  return response.json() as Promise<T>;
}

function useResource<T>(url: string | null, refresh = 0): Result<T> {
  const [value, setValue] = useState<Result<T> & { url: string | null }>({ url: null });
  useEffect(() => {
    if (!url) return;
    const controller = new AbortController();
    let timer: number | undefined;
    async function update() {
      try {
        const data = await api<T>(url!, { signal: controller.signal });
        if (!controller.signal.aborted) setValue({ url, data });
      } catch (error) {
        if (!controller.signal.aborted) setValue({ url, error: (error as Error).message });
      } finally {
        if (refresh && !controller.signal.aborted) timer = window.setTimeout(update, refresh);
      }
    }
    void update();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [url, refresh]);
  return url && value.url === url ? value : {};
}

function navigate(path: string) {
  history.pushState(null, '', path);
  window.dispatchEvent(new PopStateEvent('popstate'));
}

function Link({ to, children, className, current }: {
  to: string; children: ReactNode; className?: string; current?: 'page' | 'location';
}) {
  function follow(event: MouseEvent<HTMLAnchorElement>) {
    if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    navigate(to);
  }
  return <a href={to} onClick={follow} className={className} aria-current={current}>{children}</a>;
}

function Notice({ children, error = false }: { children: ReactNode; error?: boolean }) {
  return <p className={error ? 'notice error' : 'notice'} role={error ? 'alert' : 'status'}>{children}</p>;
}

function EvidenceDrawer({ url, eventId, close }: { url: string; eventId: string; close: () => void }) {
  const closeButton = useRef<HTMLButtonElement>(null);
  const result = useResource<Evidence>(url);
  useEffect(() => { closeButton.current?.focus(); }, [eventId]);
  return <aside className="drawer" aria-labelledby="evidence-title" onKeyDown={event => {
    if (event.key === 'Escape') { event.stopPropagation(); close(); }
  }}>
    <div className="drawer-header">
      <h2 id="evidence-title">Original record</h2>
      <button ref={closeButton} onClick={close} aria-label="Close evidence" className="icon-button">×</button>
    </div>
    <p className="mono event-id">{eventId}</p>
    {result.error ? <Notice error>{result.error}</Notice> : result.data ? <>
      <dl className="source">
        <dt>Capture</dt><dd>{result.data.raw_ref.path}</dd>
        <dt>Line</dt><dd>{result.data.raw_ref.line}</dd>
      </dl>
      <pre>{result.data.record}</pre>
    </> : <Notice>Loading evidence…</Notice>}
  </aside>;
}

type SlmJob = {
  run_id: string; model: string; created_at: string; state: 'running' | 'complete' | 'failed';
  error: string | null;
  result: {
    decision: { verdict: string; risk: string; claims: { kind: string; text: string; evidence_ids: string[] }[];
      limitations: string[]; next_step: string };
    metrics: { model: string; source: string; elapsed_s: number; unavailable_evidence_count?: number };
  } | null;
};

function SlmPanel({ caseId, readOnly, citation }: {
  caseId: string; readOnly: boolean; citation: (id: string, label: string) => ReactNode;
}) {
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

  async function startInvestigation() {
    setSubmitting(true);
    setError('');
    try {
      const job = await api<SlmJob>(route, { method: 'POST' });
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
      {!readOnly && <button className="primary" onClick={startInvestigation} disabled={submitting || active}>
        {submitting || active ? 'Investigation running…' : 'Run AI investigation'}
      </button>}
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

function Review({ detail, kind, itemId, shadow }: {
  detail: Detail; kind: string; itemId: string; shadow: boolean;
}) {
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
  async function open() {
    setOpening(true);
    setError('');
    try {
      const data = await api<{ case_id: string }>(`/alerts/${segment(itemId)}/case`, { method: 'POST' });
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
        {kind === 'alerts' && shadow && <span className="pill">Shadow alert</span>}
        {kind === 'alerts' && !shadow && (detail.case_id
          ? <Link className="primary" to={`/cases/${segment(detail.case_id)}`}>View case</Link>
          : <button className="primary" onClick={open} disabled={opening}>{opening ? 'Opening…' : 'Open case'}</button>)}
        {kind === 'cases' && <span className="pill verified">Saved case</span>}
        {observation && <span className="pill">Below alert threshold</span>}
      </header>
      {error && <Notice error>{error}</Notice>}
      <dl className="metadata">
        <div><dt>Account</dt><dd>{alert.username}</dd></div>
        <div><dt>Host</dt><dd>{alert.host}</dd></div>
        <div><dt>Source IP</dt><dd>{alert.source_ip || "Unavailable"}</dd></div>
        <div><dt>Triggered (UTC)</dt><dd>{stamp(alert.triggered_at)}</dd></div>
      </dl>
      {detail.created_at && <p className="case-id mono">Case {detail.case_id} · Opened {stamp(detail.created_at)}</p>}
      <section className="panel">
        <div className="panel-heading">
          <h2>{observation ? "Detected signal" : "Finding"}</h2>
          {investigation && <span className={`pill ${investigation.status === 'confirmed' ? 'verified' : 'attention'}`}>
            {investigation.status === 'confirmed' ? 'Rule confirmed' : 'Insufficient evidence'}
          </span>}
        </div>
        {observation ? <>
          <p>{alert.summary}</p>
          <p>Evidence score {alert.risk_score} · Alert threshold {alert.alert_threshold}</p>
          {alert.limitation && <p>{alert.limitation}</p>}
        </> : investigation ? <p>{investigation.finding}</p>
          : <Notice>No saved finding is available for this alert.</Notice>}
      </section>
      {kind === 'cases' && <SlmPanel caseId={itemId} readOnly={shadow} citation={citation} />}
      <section className="panel">
        <div className="panel-heading"><h2>{observation ? 'Cited evidence' : 'Evidence timeline'}</h2>
          <span className="quiet">{observation ? `${alert.evidence_ids.length} cited records`
            : `${investigation?.timeline.length ?? 0} verified records`}</span>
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
            <span className="pill attention">{investigation?.missing_evidence_ids.includes(id) ? 'Missing event' :
              investigation?.unverified_evidence_ids.includes(id) ? 'Unverified' : 'Cited'}</span>
          </li>)}
        </ul></div>}
      </section>
      {investigation?.limitations.length ? <section className="panel limitations">
        <h2>Limitations</h2><ul>{investigation.limitations.map((text, i) => <li key={i}>{text}</li>)}</ul>
      </section> : null}
    </section>
    {selected && <EvidenceDrawer eventId={selected} close={close}
      url={`/${kind}/${segment(itemId)}/evidence/${segment(selected)}`} />}
  </div>;
}

function Queue({ kind, itemId, refresh }: { kind: string; itemId: string; refresh: number }) {
  const [query, setQuery] = useState('');
  const [page, setPage] = useState(0);
  const result = useResource<Page>(`/${kind}?offset=${page * PAGE_SIZE}&limit=${PAGE_SIZE}${kind === 'alerts' ? '&q=' + segment(query) : ''}`, refresh);
  const name = queueNames[kind];
  return <aside className="queue" aria-label={name}>
    <div className="queue-heading"><h2>{name}</h2>
      {result.data && <span className="count" aria-label={`${result.data.total} results`}>{result.data.total}</span>}
    </div>
    {kind === 'alerts' && <label className="search"><span>Filter alerts</span>
      <input type="search" placeholder="Account, host, or IP" maxLength={128} value={query}
        onChange={e => { setQuery(e.target.value); setPage(0); }} />
    </label>}
    {result.error ? <Notice error>{result.error}</Notice> : !result.data ? <Notice>Loading {kind}…</Notice> :
      result.data.items.length === 0 ? <Notice>{query ? 'No matching alerts.' :
        kind === 'alerts' ? 'No alerts in this capture.' :
        kind === 'observations' ? 'No observations in this capture.' : 'No saved cases yet.'}</Notice> :
      <ul className="queue-list">{result.data.items.map(item => {
        const alert = 'case_id' in item ? item.alert : item;
        const id = 'case_id' in item ? item.case_id : alert.alert_id;
        return <li key={id}><Link to={`/${kind}/${segment(id)}`} className="queue-item"
          current={id === itemId ? 'location' : undefined}>
          <strong>{title(alert.rule_id)}</strong>
          <span>{alert.username} · {alert.host}</span>
          <time dateTime={alert.triggered_at}>{alert.triggered_at.slice(0, 10)} · {shortTime(alert.triggered_at)} UTC</time>
        </Link></li>;
      })}</ul>}
    {result.data && (page > 0 || result.data.total > PAGE_SIZE) && <nav className="pagination" aria-label="Queue pages">
      <button onClick={() => setPage(page - 1)} disabled={page === 0}>Previous</button>
      <button onClick={() => setPage(page + 1)} disabled={(page + 1) * PAGE_SIZE >= result.data.total}>Next</button>
    </nav>}
  </aside>;
}

function App() {
  const [path, setPath] = useState(location.pathname);
  useEffect(() => {
    const sync = () => setPath(location.pathname);
    window.addEventListener('popstate', sync);
    return () => window.removeEventListener('popstate', sync);
  }, []);
  const [, base, itemId] = path.split('/');
  const kind = base === 'cases' || base === 'observations' ? base : 'alerts';
  const status = useResource<FeedStatus>('/status', 4000);
  const shadow = status.data?.mode === 'shadow';
  const refresh = shadow && kind !== 'cases' ? 3000 : 0;
  const detail = useResource<Detail>(itemId ? `/${kind}/${itemId}` : null, refresh);
  return <>
    <a className="skip" href="#review">Skip to review</a>
    <header className="topbar">
      <Link to="/alerts" className="brand"><span className="brand-mark" aria-hidden="true">N</span> Noxalyt</Link>
      <nav aria-label="Analyst navigation">
        <Link to="/alerts" current={kind === 'alerts' ? 'page' : undefined}>Alerts</Link>
        <Link to="/observations" current={kind === 'observations' ? 'page' : undefined}>Observations</Link>
        <Link to="/cases" current={kind === 'cases' ? 'page' : undefined}>Cases</Link>
      </nav>
      <span className="console-label">Analyst console</span>
    </header>
    {shadow && <div className="shadow-status">
      <strong>Shadow mode</strong>
      {status.data?.state === 'ready' && <span>
        {status.data.events} events · {status.data.alerts} shadow alerts · {status.data.observations} observations
        {status.data.evaluated_at && ` · Evaluated ${shortTime(status.data.evaluated_at)} UTC`}
      </span>}
      {status.data?.state === 'waiting' && <span>Waiting for the first evaluation.</span>}
      {status.data?.state === 'stale' && <span>Showing the last readable evaluation.</span>}
      {status.data?.state === 'error' && <span>The shadow batch could not be read.</span>}
    </div>}
    <div className="workspace">
      <Queue kind={kind} itemId={itemId} refresh={refresh} key={kind} />
      <main id="review" tabIndex={-1}>
        {!itemId ? <div className="empty"><h1>{kind === 'alerts' ? 'Alert review' : kind === 'observations' ? 'Observations' : 'Saved cases'}</h1>
          <p>{kind === 'alerts' ? 'Select an alert to review its finding and evidence.'
            : kind === 'observations' ? 'Select an observation to inspect the signal and its cited records.'
              : 'Select a case to reopen the saved investigation.'}</p>
          {kind === 'alerts' && <p><Link to="/observations" className="text-link">View observations</Link> for signals below the alert threshold.</p>}
        </div> : detail.error ? <Notice error>{detail.error}</Notice> : detail.data
          ? <Review detail={detail.data} itemId={itemId} kind={kind} shadow={Boolean(shadow)} key={path} />
          : <Notice>Loading review…</Notice>}
      </main>
    </div>
  </>;
}

createRoot(document.getElementById('root')!).render(<App />);
