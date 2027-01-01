import { CaseOperations } from '../components/CaseOperations';
import { SlmPanel } from '../components/SlmPanel';
import { ArrowUpRight, ChevronRight, TriangleAlert } from 'lucide-react';
import { Events, Inspector, alias } from '../components/Events';
import { useEffect, useRef, useState } from 'react';
import { useResource } from '../api';
import { Notice, Pill, postJson } from '../components';
import { Link, navigate, useLocation, useSession } from '../router';
import {
  segment,
  stamp,
  title,
  type Alert,
  type Case,
  type Detail,
  type FeedStatus,
  type Page,
  type SourceCoverage,
  type SourceSummary,
  type SourcesResponse,
} from '../types';

const PAGE_SIZE = 25;
const queueNames: Record<string, string> = {
  alerts: 'Alerts',
  observations: 'Observations',
  cases: 'Cases',
};

function coverageNote(coverage: SourceCoverage | null): string {
  if (!coverage?.status) return '';
  const missing = coverage.unobserved_session_kinds?.map((kind) => kind.replaceAll('_', ' '));
  const details = [];
  if (coverage.http_status_events != null) {
    details.push(coverage.http_status_events
      ? `${coverage.http_status_events.toLocaleString()} proxy records checked for HTTP error bursts.`
      : 'No usable proxy status records.');
  }
  if (coverage.completed_reset_events) {
    details.push(`${coverage.completed_reset_events} completed reset records checked.`);
  }
  if (missing?.length) details.push(`Session rule lacks ${missing.join(' and ')}.`);
  else if (coverage.session_rule_version) details.push(`Session rule v${coverage.session_rule_version} evaluated.`);
  return details.join(' ') || `Coverage: ${coverage.status.replaceAll('_', ' ')}.`;
}

function SourceDetails({ source, compact = false }: { source?: SourceSummary | null; compact?: boolean }) {
  if (!source) return null;
  const stageTone = source.state === 'error' || source.state === 'unprocessed' ? 'attention' : 'verified';
  const coverage = coverageNote(source.coverage);
  return (
    <div className={compact ? 'source-details compact' : 'source-details'}>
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
      {!compact && source.state === 'unprocessed' && (
        <Notice>
          This run is {source.stage === 'raw' ? 'captured' : 'normalized'} but has not been detected or reviewed yet. No
          alerts can be reviewed from it until pipeline preparation is run for this run.
        </Notice>
      )}
      {!compact && coverage && <Notice>{coverage}</Notice>}
      {!compact && source.kind === 'detection' && !source.error && (
        <p className="quiet">Showing detection output without a reviewed finding bundle.</p>
      )}
    </div>
  );
}

function SourceCatalogOverview({ kind, sources }: { kind: string; sources: SourceSummary[] }) {
  if (!sources.length) return <Notice>No telemetry sources were discovered under the configured data root.</Notice>;
  return (
    <section className="panel source-overview" aria-label="Discovered telemetry sources">
      <div className="panel-heading">
        <h2>Discovered sources</h2>
        <span className="quiet">{sources.length} runs · choose one in the queue selector</span>
      </div>
      <p className="quiet">
        {sources.filter((source) => source.state === 'unprocessed').length} unprocessed ·{' '}
        {sources.filter((source) => source.coverage?.unobserved_session_kinds?.length).length} missing session signals.
        Zero alerts can reflect incomplete coverage.
      </p>
      <div className="source-card-grid">
        {sources.map((source) => (
          <button
            type="button"
            key={source.source_id}
            className="source-card"
            onClick={() => navigate(`/${kind}?source=${segment(source.source_id)}`)}
          >
            <span className="source-card-head">
              <strong>{source.lab_label}</strong>
              <Pill tone={source.state === 'error' || source.state === 'unprocessed' ? 'attention' : 'verified'}>
                {source.stage}
              </Pill>
            </span>
            <span className="mono source-card-run">{source.run_id}</span>
            <span className="quiet">
              {source.alerts} alerts · {source.observations} observations
              {source.events != null && <> · {source.events.toLocaleString()} events</>}
            </span>
            {source.coverage?.status && source.coverage.status !== 'evaluated' && (
              <span className="source-coverage-warning">{source.coverage.status === 'partial' ? 'Partial coverage · session signals missing' : source.coverage.status.replaceAll('_', ' ')}</span>
            )}
            {source.state === 'unprocessed' && <span className="quiet">Not detected/reviewed yet</span>}
            {source.error && <span className="source-coverage-warning">{source.error}</span>}
          </button>
        ))}
      </div>
    </section>
  );
}

function Review({ detail, kind, itemId, shadow }: { detail: Detail; kind: string; itemId: string; shadow: boolean }) {
  const session = useSession();
  const [selected, setSelected] = useState<string | null>(() =>
    matchMedia('(min-width: 1050px)').matches ? (detail.investigation?.timeline.at(-1)?.event_id ?? null) : null,
  );
  useEffect(() => {
    function key(e: KeyboardEvent) {
      if (e.key === 'Escape' && selected && !document.querySelector('dialog[open],.access-panel')) close();
    }
    window.addEventListener('keydown', key);
    return () => window.removeEventListener('keydown', key);
  }, [selected]);
  const [opening, setOpening] = useState(false);
  const [error, setError] = useState('');
  const trigger = useRef<HTMLButtonElement | null>(null);
  const { alert, investigation } = detail;
  const observation = kind === 'observations';
  const reviewLabel = kind === 'cases' ? 'Case review' : observation ? 'Observation' : 'Alert review';
  const shown = new Set(investigation?.timeline.map((row) => row.event_id));

  function close() {
    setSelected(null);
    trigger.current?.focus({ preventScroll: true });
  }
  const sourceQuery = kind !== 'cases' && alert.source_id ? `?source=${segment(alert.source_id)}` : '';
  async function open() {
    setOpening(true);
    setError('');
    try {
      const data = await postJson<{ case_id: string }>(`/alerts/${segment(itemId)}/case${sourceQuery}`);
      navigate(`/cases/${segment(data.case_id)}`);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setOpening(false);
    }
  }
  const [tab, setTab] = useState<string>(investigation?.timeline.length ? 'Events' : 'Evidence');
  const [search, setSearch] = useState('');
  const rows = investigation?.timeline ?? [];
  const ids = [...new Set([...rows.map((r) => r.event_id), ...alert.evidence_ids])];
  const saved = kind === 'cases';
  function select(id: string) {
    if (document.activeElement instanceof HTMLButtonElement && !document.activeElement.closest('.drawer'))
      trigger.current = document.activeElement;
    setSelected(id);
  }
  function citation(id: string, label: string) {
    const index = rows.findIndex((r) => r.event_id === id);
    return (
      <button className="citation" title={id} aria-expanded={selected === id} onClick={() => select(id)}>
        {index >= 0 ? alias(index) : label} <ArrowUpRight />
      </button>
    );
  }
  const matches = ids.filter((id, i) =>
    [id, alias(i), rows[i]?.timestamp, rows[i]?.outcome, rows[i]?.event_type]
      .join(' ')
      .toLowerCase()
      .includes(search.trim().toLowerCase()),
  );
  const tabs = [
    ...(rows.length ? ['Events'] : []),
    'Evidence',
    'Analysis',
    ...(saved ? ['Workflow', 'Response', 'Audit'] : []),
  ];
  const failed = rows.filter((r) => r.outcome === 'failed').length;
  return (
    <div className={selected ? 'review-grid with-evidence' : 'review-grid'}>
      <main className="review" aria-label={reviewLabel}>
        <header className="review-header">
          <div className="inline-actions context">
            <span>
              <TriangleAlert />
              {observation
                ? 'Below alert threshold'
                : investigation
                  ? investigation.status === 'confirmed'
                    ? 'Rule confirmed'
                    : 'Insufficient evidence'
                  : reviewLabel}
            </span>
            {alert.rule_version && <span>Rule v{alert.rule_version}</span>}
            {saved && <span>Saved case</span>}
            <time>{stamp(alert.triggered_at)}</time>
          </div>
          <div className="panel-heading">
            <h1>{title(alert.rule_id)}</h1>
            {saved && (
              <button className="primary" onClick={() => setTab('Response')}>
                Review response <ArrowUpRight />
              </button>
            )}
            {kind === 'alerts' && shadow && <Pill>Shadow alert</Pill>}
            {kind === 'alerts' &&
              !shadow &&
              (detail.case_id ? (
                <Link className="primary" to={`/cases/${segment(detail.case_id)}`}>
                  View case
                </Link>
              ) : session.permissions.analyze ? (
                <button className="primary" onClick={open} disabled={opening}>
                  {opening ? 'Opening…' : 'Open case'}
                </button>
              ) : (
                <Pill>Analyst role required to open a case</Pill>
              ))}
          </div>
          <p>
            {alert.summary ||
              (alert.rule_id === 'ssh-success-after-failures' &&
              investigation?.status === 'confirmed' &&
              failed &&
              rows.at(-1)?.outcome === 'success'
                ? failed + ' failed attempts preceded a successful login to ' + alert.host + '.'
                : [alert.username, alert.host, alert.source_ip].filter(Boolean).join(' · '))}
          </p>
        </header>
        {error && <Notice error>{error}</Notice>}
        <nav className="subtabs" aria-label="Investigation sections">
          {tabs.map((t) => (
            <button key={t} aria-current={tab === t ? 'page' : undefined} onClick={() => setTab(t)}>
              {t}
              {t === 'Events' ? ' ' + rows.length : ''}
            </button>
          ))}
        </nav>
        <div hidden={tab !== 'Events'}>
          <Events detail={detail} selected={selected} select={select} />
        </div>
        {tab === 'Evidence' && (
          <section className="panel">
            <div className="panel-heading">
              <h2>Cited records · {ids.length}</h2>
              <input
                type="search"
                aria-label="Filter evidence"
                placeholder="ID, time, type or outcome"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </div>
            {!matches.length && <Notice>{ids.length ? 'No matching records.' : 'No evidence cited.'}</Notice>}
            {matches.map((id) => (
              <button className={'record ' + (selected === id ? 'selected' : '')} key={id} onClick={() => select(id)}>
                <span className="mono">{id}</span>
                {shown.has(id)
                  ? 'Verified'
                  : investigation?.missing_evidence_ids.includes(id)
                    ? 'Missing event'
                    : investigation?.unverified_evidence_ids.includes(id)
                      ? 'Unverified'
                      : id === alert.anchor_event_id
                        ? 'Sign-in record'
                        : id === alert.trigger_event_id
                          ? 'Fingerprint change record'
                          : 'Cited'}
                <ChevronRight />
              </button>
            ))}
            {detail.source && <SourceDetails source={detail.source} />}
          </section>
        )}
        <div hidden={tab !== 'Analysis'}>
          <section className="panel">
            <h2>{observation ? 'Detected signal' : 'Finding'}</h2>
            {observation ? (
              <>
                <p>{alert.summary}</p>
                <p>
                  Evidence score {alert.risk_score ?? '—'} · Alert threshold {alert.alert_threshold ?? '—'}
                </p>
                <p>{alert.limitation}</p>
              </>
            ) : investigation ? (
              <>
                <p>{investigation.finding}</p>
                {investigation.limitations.map((l, i) => (
                  <p key={i} className="caveat">
                    {l}
                  </p>
                ))}
              </>
            ) : (
              <Notice>No saved finding available.</Notice>
            )}
            <dl className="metadata">
              {Object.entries({
                Rule: alert.rule_id,
                Threshold: alert.request_threshold && `${alert.request_threshold} requests in ${alert.window_seconds} s`,
                Account: alert.username,
                Host: alert.host,
                'Source IP': alert.source_ip,
                Source: alert.source_label,
                Opened: detail.created_at && stamp(detail.created_at),
                'Alert ID': alert.alert_id,
              }).map(
                ([key, v]) =>
                  v && (
                    <div key={key}>
                      <dt>{key}</dt>
                      <dd>{v}</dd>
                    </div>
                  ),
              )}
            </dl>
            <div className="inline-actions">
              {(alert.username || alert.source_ip) && (
                <Link className="text-link" to={'/knowledge?scope=observed&q=' + segment(alert.username || alert.source_ip)}>
                  {alert.username ? 'Account graph' : 'Source IP graph'}
                </Link>
              )}
              <Link className="text-link" to="/graph-intelligence?scope=observed">
                Graph Intelligence
              </Link>
              <Link className="text-link" to="/llmops">
                LLMOps & audit
              </Link>
            </div>
          </section>
          {saved && <SlmPanel caseId={itemId} readOnly={shadow} citation={citation} />}
        </div>
        {saved && (
          <div hidden={!['Workflow', 'Response', 'Audit'].includes(tab)}>
            <CaseOperations caseId={itemId} tab={tab} citation={citation} />
          </div>
        )}
      </main>
      {selected && (
        <Inspector
          detail={detail}
          selected={selected}
          select={select}
          close={close}
          ids={ids}
          url={`/${kind}/${segment(itemId)}/evidence/${segment(selected)}${sourceQuery}`}
        />
      )}
    </div>
  );
}
function RecentCases() {
  const cases = useResource<Page<Case>>('/cases?limit=5');
  return (
    <section className="panel">
      <div className="panel-heading">
        <h2>Recently opened cases</h2>
        <Link className="text-link" to="/cases">
          All cases
        </Link>
      </div>
      {cases.error ? (
        <Notice error>{cases.error}</Notice>
      ) : !cases.data ? (
        <Notice>Loading cases…</Notice>
      ) : !cases.data.items.length ? (
        <Notice>No saved cases yet.</Notice>
      ) : (
        cases.data.items.map(({ case_id, alert, created_at }) => (
          <Link key={case_id} className="recent" to={'/cases/' + segment(case_id)}>
            <span>{title(alert.rule_id)}</span>
            <span className="mono">
              {alert.username} · {alert.host}
            </span>
            <span className="mono">{case_id}</span>
            <time>{stamp(created_at)}</time>
            <ChevronRight />
          </Link>
        ))
      )}
    </section>
  );
}

function Queue({
  kind,
  active,
  refresh,
  source,
  onSourceChange,
  sources,
  catalogMode,
  selectedSource,
  sourcesError,
}: {
  kind: string;
  active: boolean;
  refresh: number;
  source: string;
  onSourceChange: (source: string) => void;
  sources: SourceSummary[];
  catalogMode: boolean;
  selectedSource: SourceSummary | null;
  sourcesError?: string;
}) {
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const [order, setOrder] = useState('Newest first');
  const [revision, retry] = useState(0);
  const [query, setQuery] = useState('');
  const [page, setPage] = useState(0);
  useEffect(() => {
    if (active) setPage(0);
  }, [source, kind]);
  const sourceParam = catalogMode && source ? `&source=${segment(source)}` : '';
  const result = useResource<Page<Alert | Case>>(
    active
      ? `/${kind}?offset=${page * PAGE_SIZE}&limit=${PAGE_SIZE}${kind === 'alerts' ? '&q=' + segment(query) : ''}${sourceParam}`
      : null,
    refresh,
    revision,
  );
  const name = queueNames[kind] ?? 'Alerts';
  let emptyText =
    kind === 'alerts'
      ? 'No alerts in this capture.'
      : kind === 'observations'
        ? 'No observations in this capture.'
        : 'No saved cases yet.';
  if (query) emptyText = 'No matching ' + kind + '.';
  else if (selectedSource) {
    if (selectedSource.state === 'error') emptyText = selectedSource.error || 'This source could not be loaded.';
    else if (selectedSource.state === 'unprocessed') emptyText = 'This source has no processed alerts yet.';
    else if (kind === 'alerts' && selectedSource.alerts === 0) emptyText = 'No alerts in this source.';
    else if (kind === 'observations' && selectedSource.observations === 0)
      emptyText = 'No observations in this source.';
    else if (kind === 'cases') emptyText = 'No saved cases for this source.';
  } else if (catalogMode) {
    emptyText =
      kind === 'cases'
        ? 'No saved cases yet.'
        : kind === 'alerts'
          ? 'No alerts across the configured sources.'
          : 'No observations across the configured sources.';
  }
  const items = (result.data?.items ?? [])
    .map((item) => {
      const a = 'case_id' in item ? item.alert : item;
      const id = 'case_id' in item ? item.case_id : a.alert_id;
      const link =
        '/' + kind + '/' + segment(id) + (kind !== 'cases' && a.source_id ? '?source=' + segment(a.source_id) : '');
      return { a, id, link };
    })
    .filter(({ a, id }) => {
      const day = a.triggered_at.slice(0, 10);
      return (
        (!from || day >= from) &&
        (!to || day <= to) &&
        (kind === 'alerts' ||
          [id, a.username, a.source_ip, a.host, a.rule_id].join(' ').toLowerCase().includes(query.toLowerCase()))
      );
    })
    .sort(({ a }, { a: b }) =>
      order === 'Account'
        ? a.username.localeCompare(b.username)
        : (Date.parse(a.triggered_at) - Date.parse(b.triggered_at)) * (order === 'Newest first' ? -1 : 1),
    );
  return (
    <section className="queue" aria-label={name}>
      <div className="panel-heading">
        <h2>
          {name} {result.data?.total}
        </h2>
        {catalogMode && (
          <label className="source-select">
            <span>Lab / source</span>
            <select
              value={source}
              onChange={(event) => onSourceChange(event.target.value)}
              aria-label="Filter by lab source"
            >
              <option value="">All sources ({sources.length})</option>
              {sources.map((item) => (
                <option key={item.source_id} value={item.source_id}>
                  {item.label} ·{' '}
                  {item.state === 'error'
                    ? 'error'
                    : item.state === 'unprocessed'
                      ? item.stage
                      : `${item.alerts} alerts`}
                </option>
              ))}
            </select>
          </label>
        )}
      </div>
      {catalogMode && sourcesError && <Notice error>{sourcesError}</Notice>}
      {catalogMode && selectedSource && <SourceDetails source={selectedSource} />}
      <div className="filter-grid">
        <label className="field">
          {kind === 'alerts' ? 'Search alerts' : 'Search this page'}
          <input
            type="search"
            placeholder="Account, host or IP"
            maxLength={128}
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              if (kind === 'alerts') setPage(0);
            }}
          />
        </label>
        <label className="field">
          Triggered from (UTC)
          <input type="date" value={from} onChange={(e) => setFrom(e.target.value)} />
        </label>
        <label className="field">
          Through (UTC)
          <input type="date" value={to} onChange={(e) => setTo(e.target.value)} />
        </label>
        <label className="field">
          Order
          <select value={order} onChange={(e) => setOrder(e.target.value)}>
            <option>Newest first</option>
            <option>Oldest first</option>
            <option>Account</option>
          </select>
        </label>
        <button
          onClick={() => {
            setFrom('');
            setTo('');
            setQuery('');
            setPage(0);
            setOrder('Newest first');
            onSourceChange('');
          }}
        >
          Clear filters
        </button>
      </div>
      {result.data && result.data.total > PAGE_SIZE && (
        <p className="quiet">
          Dates and order apply to this page · Page {page + 1} of {Math.ceil(result.data.total / PAGE_SIZE)}
        </p>
      )}
      {result.error ? (
        <Notice error>
          Could not load {kind}. {result.error} <button onClick={() => retry((v) => v + 1)}>Retry</button>
        </Notice>
      ) : !result.data ? (
        <Notice>Loading {kind}…</Notice>
      ) : !items.length ? (
        <Notice>{result.data.items.length ? 'No matches on this page. Adjust filters.' : emptyText}</Notice>
      ) : (
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>Detection</th>
                <th>Account</th>
                <th>Source IP</th>
                <th>Host</th>
                <th>Triggered (UTC)</th>
                <th>Records</th>
                <th>Source</th>
              </tr>
            </thead>
            <tbody>
              {items.map(({ a, id, link }) => (
                <tr
                  key={link}
                  onClick={(e) => {
                    if (!(e.target as HTMLElement).closest('a')) navigate(link);
                  }}
                >
                  <td>
                    <Link to={link} title={id}>
                      {title(a.rule_id)}
                    </Link>
                    {kind === 'cases' && <small className="mono">{id}</small>}
                  </td>
                  <td className="mono">{a.username || '—'}</td>
                  <td className="mono">{a.source_ip || '—'}</td>
                  <td className="mono">{a.host || '—'}</td>
                  <td>
                    <time>{stamp(a.triggered_at).replace(' UTC', '')}</time>
                  </td>
                  <td className="mono">{a.evidence_ids.length}</td>
                  <td>{a.source_label || a.lab_label || '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {result.data?.unavailable_sources?.length ? (
        <Notice error>
          Some sources could not be loaded:{' '}
          {result.data.unavailable_sources.map((item) => `${item.source_id} (${item.error})`).join('; ')}
        </Notice>
      ) : null}
      {result.data && (page > 0 || result.data.total > PAGE_SIZE) && (
        <nav className="pagination" aria-label="Queue pages">
          <button onClick={() => setPage(page - 1)} disabled={page === 0}>
            Previous
          </button>
          <button onClick={() => setPage(page + 1)} disabled={(page + 1) * PAGE_SIZE >= result.data.total}>
            Next
          </button>
        </nav>
      )}
    </section>
  );
}

export function CasesView({
  kind,
  itemId,
  feedStatus,
  shadow,
}: {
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
  const queueSource = useRef(source);
  if (!itemId) queueSource.current = source;
  const selectedSource = sources.find((item) => item.source_id === queueSource.current) ?? null;
  const detailUrl = itemId
    ? `/${kind}/${segment(itemId)}${kind !== 'cases' && source ? `?source=${segment(source)}` : ''}`
    : null;
  const detail = useResource<Detail>(detailUrl, refresh);
  const overview = location.pathname === '/';
  function changeSource(next: string) {
    navigate('/' + kind + (next ? '?source=' + segment(next) : ''));
  }
  return (
    <>
      <main className="page" hidden={!!itemId}>
        <header className="page-header">
          <h1>{overview ? 'Operations overview' : 'Investigation queue'}</h1>
          {catalogMode && (
            <span className="quiet">
              {sources.length} sources · {feedStatus?.events?.toLocaleString() ?? '—'} reported events · {feedStatus?.alerts ?? '—'} alerts ·{' '}
              {feedStatus?.observations ?? '—'} observations
            </span>
          )}
        </header>
        <nav className="subtabs" aria-label="Queues">
          {Object.entries(queueNames).map(([key, name]) => (
            <Link
              key={key}
              current={key === kind ? 'page' : undefined}
              to={'/' + key + (source ? '?source=' + segment(source) : '')}
            >
              {name}
            </Link>
          ))}
        </nav>
        <Queue
          active={!itemId}
          kind={kind}
          refresh={refresh}
          key={kind}
          source={queueSource.current}
          onSourceChange={changeSource}
          sources={sources}
          catalogMode={catalogMode}
          selectedSource={selectedSource}
          sourcesError={sourcesResult.error}
        />
        {overview && <RecentCases />}
        {catalogMode && !selectedSource && <SourceCatalogOverview kind={kind} sources={sources} />}
      </main>
      {itemId &&
        (detail.error ? (
          <Notice error>{detail.error}</Notice>
        ) : detail.data ? (
          <Review detail={detail.data} itemId={itemId} kind={kind} shadow={shadow} key={detailUrl} />
        ) : (
          <Notice>Loading review…</Notice>
        ))}
    </>
  );
}
