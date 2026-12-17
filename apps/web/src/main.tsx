import { useEffect, useRef, useState, type MouseEvent, type ReactNode } from 'react';
import { createRoot } from 'react-dom/client';
import './styles.css';

type Alert = {
  alert_id: string; rule_id: string; username: string; host: string;
  source_ip: string; triggered_at: string; evidence_ids: string[];
};
type Finding = {
  status: string; finding: string; limitations: string[];
  timeline: { event_id: string; timestamp: string; outcome: string }[];
  missing_evidence_ids: string[]; unverified_evidence_ids: string[];
};
type Case = { case_id: string; created_at: string; alert: Alert };
type Detail = { alert: Alert; case_id: string | null; investigation: Finding | null; created_at?: string };
type Evidence = { record: string; raw_ref: { path: string; line: number } };
type Page = { items: (Alert | Case)[]; total: number };
type Result<T> = { data?: T; error?: string };

const title = (rule: string) => rule === 'ssh-success-after-failures'
  ? 'SSH success after failures' : rule.replaceAll('-', ' ');
const stamp = (timestamp: string) => timestamp.replace('T', ' ').replace(/\+00:00$/, 'Z');
const shortTime = (timestamp: string) => stamp(timestamp).slice(11, 19);
const segment = encodeURIComponent;
const PAGE_SIZE = 25;

async function api<T>(path: string, options?: RequestInit): Promise<T> {
  const response = await fetch('/api' + path, options);
  if (!response.ok) {
    const body = await response.json().catch(() => null);
    throw new Error(typeof body?.detail === 'string' ? body.detail : 'Request failed.');
  }
  return response.json() as Promise<T>;
}

function useResource<T>(url: string | null): Result<T> {
  const [value, setValue] = useState<Result<T> & { url: string | null }>({ url: null });
  useEffect(() => {
    if (!url) return;
    const controller = new AbortController();
    api<T>(url, { signal: controller.signal }).then(
      data => { if (!controller.signal.aborted) setValue({ url, data }); },
      error => { if (!controller.signal.aborted) setValue({ url, error: error.message }); },
    );
    return () => controller.abort();
  }, [url]);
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

function Review({ detail, kind, itemId }: { detail: Detail; kind: string; itemId: string }) {
  const [selected, setSelected] = useState<string | null>(null);
  const [opening, setOpening] = useState(false);
  const [error, setError] = useState('');
  const trigger = useRef<HTMLButtonElement | null>(null);
  const { alert, investigation } = detail;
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
    <section className="review" aria-label={kind === 'cases' ? 'Case review' : 'Alert review'}>
      <header className="review-header">
        <div>
          <p className="eyebrow">{kind === 'cases' ? 'Case review' : 'Alert review'}</p>
          <h1>{title(alert.rule_id)}</h1>
        </div>
        {kind === 'alerts' && (detail.case_id
          ? <Link className="primary" to={`/cases/${segment(detail.case_id)}`}>View case</Link>
          : <button className="primary" onClick={open} disabled={opening}>{opening ? 'Opening…' : 'Open case'}</button>)}
        {kind === 'cases' && <span className="pill verified">Saved case</span>}
      </header>
      {error && <Notice error>{error}</Notice>}
      <dl className="metadata">
        <div><dt>Account</dt><dd>{alert.username}</dd></div>
        <div><dt>Host</dt><dd>{alert.host}</dd></div>
        <div><dt>Source IP</dt><dd>{alert.source_ip}</dd></div>
        <div><dt>Triggered (UTC)</dt><dd>{stamp(alert.triggered_at)}</dd></div>
      </dl>
      {detail.created_at && <p className="case-id mono">Case {detail.case_id} · Opened {stamp(detail.created_at)}</p>}
      <section className="panel">
        <div className="panel-heading">
          <h2>Finding</h2>
          {investigation && <span className={`pill ${investigation.status === 'confirmed' ? 'verified' : 'attention'}`}>
            {investigation.status === 'confirmed' ? 'Rule confirmed' : 'Insufficient evidence'}
          </span>}
        </div>
        {investigation ? <p>{investigation.finding}</p> : <Notice>No saved finding is available for this alert.</Notice>}
      </section>
      <section className="panel">
        <div className="panel-heading"><h2>Evidence timeline</h2>
          <span className="quiet">{investigation?.timeline.length ?? 0} verified records</span>
        </div>
        {investigation?.timeline.length ? <ol className="timeline">
          {investigation.timeline.map(row => <li key={row.event_id}>
            <time dateTime={row.timestamp} title={stamp(row.timestamp)}>{shortTime(row.timestamp)} UTC</time>
            <span className={`dot ${row.outcome === 'success' ? 'success' : ''}`} aria-hidden="true" />
            {citation(row.event_id, row.outcome === 'success' ? 'Successful login' : 'Failed login')}
          </li>)}
        </ol> : <Notice>No verified records are available.</Notice>}
        {remaining.length > 0 && <div className="gaps"><h3>Other cited records</h3><ul>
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

function Queue({ kind, itemId }: { kind: string; itemId: string }) {
  const [query, setQuery] = useState('');
  const [page, setPage] = useState(0);
  const result = useResource<Page>(`/${kind}?offset=${page * PAGE_SIZE}&limit=${PAGE_SIZE}${kind === 'alerts' ? '&q=' + segment(query) : ''}`);
  const name = kind === 'alerts' ? 'Alerts' : 'Cases';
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
        kind === 'alerts' ? 'No alerts in this capture.' : 'No saved cases yet.'}</Notice> :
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
  const kind = base === 'cases' ? 'cases' : 'alerts';
  const detail = useResource<Detail>(itemId ? `/${kind}/${itemId}` : null);
  return <>
    <a className="skip" href="#review">Skip to review</a>
    <header className="topbar">
      <Link to="/alerts" className="brand"><span className="brand-mark" aria-hidden="true">N</span> Noxalyt</Link>
      <nav aria-label="Analyst navigation">
        <Link to="/alerts" current={kind === 'alerts' ? 'page' : undefined}>Alerts</Link>
        <Link to="/cases" current={kind === 'cases' ? 'page' : undefined}>Cases</Link>
      </nav>
      <span className="console-label">Analyst console</span>
    </header>
    <div className="workspace">
      <Queue kind={kind} itemId={itemId} key={kind} />
      <main id="review" tabIndex={-1}>
        {!itemId ? <div className="empty"><h1>{kind === 'alerts' ? 'Alert review' : 'Saved cases'}</h1>
          <p>{kind === 'alerts' ? 'Select an alert to review its finding and evidence.' : 'Select a case to reopen the saved investigation.'}</p>
        </div> : detail.error ? <Notice error>{detail.error}</Notice> : detail.data
          ? <Review detail={detail.data} itemId={itemId} kind={kind} key={path} />
          : <Notice>Loading review…</Notice>}
      </main>
    </div>
  </>;
}

createRoot(document.getElementById('root')!).render(<App />);
