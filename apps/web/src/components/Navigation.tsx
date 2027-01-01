import { useEffect, useRef, useState } from 'react';
import {
  Activity,
  Bell,
  ChevronRight,
  Cpu,
  FlaskConical,
  Folder,
  House,
  Network,
  Search,
  ShieldCheck,
  UserRound,
} from 'lucide-react';
import { Link, navigate } from '../router';
import { CopyButton } from '../components';
import { useResource } from '../api';
import { segment, type Case, type Page, type Session } from '../types';

const routes = [
  { path: '/', label: 'Overview', icon: House },
  { path: '/cases', label: 'Cases', icon: Folder },
  { path: '/alerts', label: 'Alerts', icon: Bell },
  { path: '/observations', label: 'Observations', icon: Activity },
  { path: '/knowledge', label: 'Knowledge Graph', icon: Network },
  { path: '/graph-intelligence', label: 'Graph Intelligence', icon: ShieldCheck },
  { path: '/llmops', label: 'LLMOps & Audit', icon: FlaskConical },
  { path: '/serving', label: 'Inference', icon: Cpu },
];

function Commands({ close }: { close: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [query, setQuery] = useState('');
  const [index, setIndex] = useState(0);
  const cases = useResource<Page<Case>>('/cases?limit=100');
  const q = query.trim().toLowerCase();
  const results = [
    ...routes.filter((r) => r.label.toLowerCase().includes(q)),
    ...(cases.data?.items ?? [])
      .filter(({ alert: a, case_id }) =>
        [case_id, a.username, a.host, a.rule_id, a.source_ip, ...a.evidence_ids].join(' ').toLowerCase().includes(q),
      )
      .map(({ case_id, alert: a }) => ({
        label: case_id + ' · ' + a.username + ' · ' + a.host,
        path: '/cases/' + segment(case_id),
      })),
    ...(q ? [{ label: 'Search graph for “' + query + '”', path: '/knowledge?q=' + segment(query) }] : []),
  ];
  useEffect(() => {
    const el = dialog.current!;
    el.showModal();
    return () => el.close();
  }, []);
  useEffect(() => {
    dialog.current?.querySelector('[aria-current]')?.scrollIntoView({ block: 'nearest' });
  }, [index]);
  function go(path: string) {
    close();
    navigate(path);
  }
  return (
    <dialog
      ref={dialog}
      className="palette"
      aria-label="Command search"
      onCancel={close}
      onClick={(e) => {
        if (e.target === dialog.current) close();
      }}
      onKeyDown={(e) => {
        if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
          e.preventDefault();
          setIndex((index + (e.key === 'ArrowDown' ? 1 : -1) + results.length) % results.length);
        }
      }}
    >
      <div>
        <input
          autoFocus
          aria-label="Search workspaces and cases"
          placeholder="Workspace, case, account, host, IP or evidence ID"
          maxLength={128}
          value={query}
          onChange={(e) => {
            setQuery(e.target.value);
            setIndex(0);
          }}
          onKeyDown={(e) => {
            if (e.key === 'Enter' && results[index]) go(results[index].path);
          }}
        />
        <div className="choices">
          {results.map((r, i) => (
            <button key={r.path} aria-current={i === index ? 'true' : undefined} onClick={() => go(r.path)}>
              {r.label}
            </button>
          ))}
        </div>
        <footer className="quiet">
          {cases.error ||
            (cases.data
              ? 'Searching ' + cases.data.items.length + ' of ' + cases.data.total + ' cases'
              : 'Loading cases…')}{' '}
          · ↑ ↓ Select · Enter Open · Esc Close
        </footer>
      </div>
    </dialog>
  );
}

export function Navigation({
  pathname,
  session,
  open,
  toggle,
}: {
  pathname: string;
  session: Session;
  open: boolean;
  toggle: () => void;
}) {
  const [commands, setCommands] = useState(false);
  const [, base, id] = pathname.split('/');
  const current = routes.find((r) => r.path === '/' + base);
  let identifier = id;
  try {
    identifier = decodeURIComponent(id || '');
  } catch {
    /* retain malformed segment */
  }
  useEffect(() => {
    function key(e: KeyboardEvent) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        if (open) toggle();
        setCommands((v) => !v);
      }
      if (e.key === 'Escape' && open) toggle();
    }
    window.addEventListener('keydown', key);
    return () => window.removeEventListener('keydown', key);
  }, [open, toggle]);
  return (
    <>
      <header className="topbar">
        <Link to="/" className="brand">
          <img src={new URL('../assets/noxalyt.svg', import.meta.url).href} alt="" />
          Noxalyt
        </Link>
        <nav className="crumbs" aria-label="Breadcrumb">
          {current && <Link to={current.path}>{current.label}</Link>}
          {id && (
            <>
              <ChevronRight />
              <strong className="mono" title={identifier}>
                {identifier}
              </strong>
              <CopyButton text={identifier} label="identifier" />
            </>
          )}
        </nav>
        <button className="search-trigger" aria-label="Search workspaces and cases" onClick={() => setCommands(true)}>
          <Search />
          <span>Search cases and workspaces</span>
          <kbd>Ctrl K</kbd>
        </button>
        <button
          className="account"
          onClick={toggle}
          title={session.actor + ' · ' + session.role}
          aria-label={'Session access for ' + session.actor}
          aria-expanded={open}
        >
          <UserRound />
          <span>{session.role}</span>
        </button>
      </header>
      <nav className="rail" aria-label="Primary navigation">
        {routes.map(({ path, label, icon: Icon }) => (
          <Link key={path} to={path} title={label} current={current?.path === path ? 'page' : undefined}>
            <Icon />
            <span>{label}</span>
          </Link>
        ))}
      </nav>
      {commands && <Commands close={() => setCommands(false)} />}
    </>
  );
}
