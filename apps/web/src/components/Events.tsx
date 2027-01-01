import { useEffect, useRef, useState } from 'react';
import {
  ArrowUpRight,
  ChevronLeft,
  ChevronRight,
  CircleCheck,
  Columns3,
  Filter,
  Minus,
  Plus,
  X,
  Dot,
} from 'lucide-react';
import { EvidenceRecord, Notice } from '../components';
import { Link } from '../router';
import { segment, stamp, type Detail, type Finding } from '../types';

type Row = Finding['timeline'][number];
export const alias = (index: number) => 'E' + String(index + 1).padStart(2, '0');
function outcome(r: Row) {
  if (r.event_type === 'http_access') return 'Proxy request · ' + r.outcome;
  if (r.event_type === 'session_user_agent_changed') return 'User-agent fingerprint changed';
  if (r.event_type === 'password_reset_used') return 'Password reset completed';
  if (r.event_type === 'login_success') return 'Successful sign-in';
  return r.outcome === 'success' ? 'Accepted' : r.outcome === 'failed' ? 'Failed' : r.outcome;
}
function Mark({ row }: { row: Row }) {
  return row.outcome === 'failed' || /^HTTP [45]\d{2}$/.test(row.outcome) ? (
    <X className="failure" />
  ) : row.outcome === 'success' ? (
    <CircleCheck className="success" />
  ) : (
    <Dot />
  );
}
function clock(row: Row) {
  return (
    row.timestamp
      .replace('T', ' ')
      .slice(11)
      .match(/^\d\d:\d\d:\d\d(?:\.\d{1,3})?/)?.[0] || row.timestamp
  );
}
type Selection = { detail: Detail; selected: string | null; select: (id: string) => void };
export function Events({ detail, selected, select }: Selection) {
  const [zoom, setZoom] = useState(1);
  const [filter, setFilter] = useState('');
  const [menu, setMenu] = useState('');
  const [hidden, setHidden] = useState<string[]>([]);
  const root = useRef<HTMLDivElement>(null);
  const rows = detail.investigation?.timeline ?? [];
  const a = detail.alert;
  const ssh = a.rule_id === 'ssh-success-after-failures';
  const columns = ssh ? ['Account', 'Source IP', 'Host'] : ['Event type'];
  const visible = rows
    .map((r, i) => ({ r, i, t: Date.parse(r.timestamp) }))
    .filter(({ r }) => !filter || outcome(r) === filter);
  const span = visible.length > 1 ? visible[visible.length - 1].t - visible[0].t : 0;
  // Preserve elapsed-time spacing unless adjacent labels would collide.
  const scaled =
    span > 0 && visible.every(({ t }, i) => !i || (t - visible[i - 1].t) / span >= 96 / (visible.length * 108 - 120));
  useEffect(() => {
    root.current?.querySelector('.tick[aria-pressed=true]')?.scrollIntoView({ inline: 'nearest', block: 'nearest' });
  }, [zoom, selected, filter]);
  if (!rows.length) return <Notice>No verified timeline. Open Evidence to inspect cited records.</Notice>;
  return (
    <div
      ref={root}
      onKeyDown={(e) => {
        if (e.key === 'Escape' && menu) {
          e.stopPropagation();
          setMenu('');
        }
      }}
    >
      <div className="panel-heading timeline-head">
        <h2>Event timeline</h2>
        <div className="inline-actions">
          <span className="quiet">
            {!scaled && visible.length > 1 ? 'Sequence · ' : ''}
            {Number.isFinite(span) && span >= 0 ? span / 1000 + ' s' : ''}
          </span>
          <button title="Zoom out" aria-label="Zoom out" disabled={zoom === 1} onClick={() => setZoom(zoom - 1)}>
            <Minus />
          </button>
          {zoom}×
          <button title="Zoom in" aria-label="Zoom in" disabled={zoom === 5} onClick={() => setZoom(zoom + 1)}>
            <Plus />
          </button>
        </div>
      </div>
      <div className="axis-scroll">
        <div className="axis" style={{ width: zoom * 100 + '%', minWidth: visible.length * 108 }}>
          <div className="track">
            {visible.map(({ r, i, t }, j) => (
              <button
                key={r.event_id}
                style={{
                  left:
                    (scaled ? (t - visible[0].t) / span : visible.length === 1 ? 0.5 : j / (visible.length - 1)) * 100 +
                    '%',
                }}
                className="tick"
                title={outcome(r) + ' · ' + r.timestamp}
                aria-label={alias(i) + ' ' + outcome(r)}
                aria-pressed={selected === r.event_id}
                onClick={() => select(r.event_id)}
              >
                {alias(i)}
                <Mark row={r} />
                <time>{clock(r)}</time>
              </button>
            ))}
          </div>
        </div>
      </div>
      <div className="panel-heading log-head">
        <h2>Event log</h2>
        <div className="inline-actions">
          <button
            className="ghost"
            aria-expanded={menu === 'filter'}
            onClick={() => setMenu(menu === 'filter' ? '' : 'filter')}
          >
            <Filter />
            {filter || 'Filter'}
          </button>
          <button
            className="ghost"
            aria-expanded={menu === 'columns'}
            onClick={() => setMenu(menu === 'columns' ? '' : 'columns')}
          >
            <Columns3 />
            Columns
          </button>
        </div>
      </div>
      {menu === 'filter' && (
        <div className="inline-actions tools">
          {['', ...new Set(rows.map(outcome))].map((v) => (
            <button
              key={v}
              aria-pressed={filter === v}
              onClick={() => {
                setFilter(v);
                setMenu('');
              }}
            >
              {v || 'All outcomes'}
            </button>
          ))}
        </div>
      )}
      {menu === 'columns' && (
        <div className="inline-actions tools">
          {columns.map((c) => (
            <label key={c}>
              <input
                type="checkbox"
                checked={!hidden.includes(c)}
                onChange={() => setHidden(hidden.includes(c) ? hidden.filter((x) => x !== c) : [...hidden, c])}
              />
              {c}
            </label>
          ))}
        </div>
      )}
      <div className="table-scroll">
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Time (UTC)</th>
              {columns
                .filter((c) => !hidden.includes(c))
                .map((c) => (
                  <th key={c}>{c}</th>
                ))}
              <th>Outcome</th>
            </tr>
          </thead>
          <tbody>
            {visible.map(({ r, i }) => (
              <tr
                key={r.event_id}
                className={selected === r.event_id ? 'selected' : ''}
                onClick={(e) => {
                  e.currentTarget.querySelector('button')?.focus({ preventScroll: true });
                  select(r.event_id);
                }}
              >
                <td>
                  <button className="row-action mono" title={r.event_id} aria-pressed={selected === r.event_id}>
                    {alias(i)}
                  </button>
                </td>
                <td title={r.timestamp}>
                  <time>{clock(r)}</time>
                </td>
                {columns.map(
                  (c, j) =>
                    !hidden.includes(c) && (
                      <td className="mono" key={c}>
                        {(ssh ? [a.username, a.source_ip, a.host][j] : r.event_type) || '—'}
                      </td>
                    ),
                )}
                <td>
                  <span className="outcome">
                    <Mark row={r} />
                    {outcome(r)}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export function Inspector({
  detail,
  selected,
  select,
  ids,
  url,
  close,
}: Selection & { ids: string[]; url: string; close: () => void }) {
  const a = detail.alert,
    f = detail.investigation;
  const pane = useRef<HTMLElement>(null);
  useEffect(() => {
    if (matchMedia('(max-width:1049px)').matches)
      pane.current?.querySelector<HTMLButtonElement>('button[aria-label="Close inspector"]')?.focus();
  }, []);
  const i = ids.indexOf(selected!);
  const row = f?.timeline.find((r) => r.event_id === selected);
  const label = row
    ? outcome(row)
    : selected === a.anchor_event_id
      ? 'Sign-in record'
      : selected === a.trigger_event_id
        ? 'Fingerprint change record'
        : 'Cited record';
  return (
    <aside ref={pane} className="drawer" aria-label="Evidence inspector">
      <div className="panel-heading">
        <h2>{row ? 'Event ' + alias(i) : 'Evidence'}</h2>
        <div className="inline-actions">
          <button
            aria-label="Previous record"
            title="Previous record"
            disabled={i <= 0}
            onClick={() => select(ids[i - 1])}
          >
            <ChevronLeft />
          </button>
          <button
            aria-label="Next record"
            title="Next record"
            disabled={i < 0 || i === ids.length - 1}
            onClick={() => select(ids[i + 1])}
          >
            <ChevronRight />
          </button>
          <button aria-label="Close inspector" title="Close inspector (Esc)" className="ghost" onClick={close}>
            <X />
          </button>
        </div>
      </div>
      <section>
        <h3 className="outcome">
          {row && <Mark row={row} />}
          {label}
        </h3>
        <dl className="inspector-meta">
          {row && (
            <>
              <dt>Time (UTC)</dt>
              <dd title={row.timestamp}>
                {stamp(row.timestamp).slice(0, 10)} {clock(row)}
              </dd>
            </>
          )}
          {a.rule_id !== 'ssh-success-after-failures' && <dt className="field-wide quiet">Alert context</dt>}
          <dt>Account</dt>
          <dd>{a.username || '—'}</dd>
          <dt>Source IP</dt>
          <dd>{a.source_ip || '—'}</dd>
          <dt>Host</dt>
          <dd>{a.host || '—'}</dd>
        </dl>
      </section>
      <EvidenceRecord key={url} url={url} eventId={selected!} />
      {f && (
        <section>
          <h2>Investigation finding</h2>
          <p>{f.finding}</p>
          {f.limitations.map((l, j) => (
            <p className="caveat" key={j}>
              <strong>Limit</strong> {l}
            </p>
          ))}
        </section>
      )}
      <section>
        <h2>Related activity</h2>
        {[a.username, a.source_ip, a.host].filter(Boolean).map((value, j) => (
          <Link key={j} className="related" to={'/knowledge?scope=observed&q=' + segment(value)}>
            {value} in Knowledge Graph <ArrowUpRight />
          </Link>
        ))}
      </section>
    </aside>
  );
}
