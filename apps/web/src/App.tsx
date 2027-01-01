import { useState, type FormEvent } from 'react';
import { getAuthToken, setAuthToken, useResource } from './api';
import { Notice, Pill } from './components';
import { Link, SessionContext, useLocation, navigate } from './router';
import { CasesView } from './views/CasesView';
import { GraphIntelligenceView } from './views/GraphIntelligenceView';
import { KnowledgeView } from './views/KnowledgeView';
import { LlmopsView } from './views/LlmopsView';
import { ServingView } from './views/ServingView';
import { shortTime, type FeedStatus, type Session } from './types';

function decodeSegment(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function AccessGate({ rejected }: { rejected: boolean }) {
  const [token, setToken] = useState('');
  const stored = Boolean(getAuthToken());
  function submit(event: FormEvent) {
    event.preventDefault();
    if (!token.trim()) return;
    setAuthToken(token.trim());
  }
  return <div className="auth-gate">
    <form className="auth-card panel" onSubmit={submit}>
      <p className="eyebrow">Protected analyst console</p>
      <h1>Noxalyt access</h1>
      <p>Authentication is enabled for this server. Enter a configured bearer token to establish your local session. Tokens are kept in this browser tab only and are never placed in URLs.</p>
      {rejected && stored && <Notice error>The stored token was rejected or is no longer valid. Enter a different token or clear the stored one.</Notice>}
      {rejected && !stored && <Notice error>A bearer token is required for this server.</Notice>}
      <label className="field">Bearer token
        <input type="password" autoComplete="off" value={token} onChange={event => setToken(event.target.value)}
          placeholder="Enter bearer token" maxLength={512} />
      </label>
      <div className="inline-actions">
        <button type="submit" className="primary" disabled={!token.trim()}>Sign in</button>
        {stored && <button type="button" className="secondary" onClick={() => setAuthToken('')}>Clear stored token</button>}
      </div>
      <p className="quiet">Roles are viewer, analyst, and admin. Viewer access is read-only; analyst can investigate, run workflows, and record decisions; admin can additionally execute allow-listed controlled actions.</p>
    </form>
  </div>;
}

function AccessPanel({ session, close }: { session: Session; close: () => void }) {
  const [token, setToken] = useState('');
  function submit(event: FormEvent) {
    event.preventDefault();
    if (!token.trim()) return;
    setAuthToken(token.trim());
    setToken('');
    close();
  }
  return <div className="access-panel panel" role="dialog" aria-label="Session access controls">
    <div className="panel-heading">
      <h2>Session access</h2>
      <button className="icon-button" aria-label="Close access controls" onClick={close}>×</button>
    </div>
    <dl className="metadata">
      <div><dt>Actor</dt><dd>{session.actor}</dd></div>
      <div><dt>Role</dt><dd>{session.role}</dd></div>
      <div><dt>Server authentication</dt><dd>{session.auth_enabled ? 'enabled' : 'disabled (local mode)'}</dd></div>
      <div><dt>Permissions</dt><dd>
        {session.permissions.view ? 'view' : ''}{session.permissions.analyze ? ', analyze' : ''}{session.permissions.admin ? ', admin' : ''}
      </dd></div>
    </dl>
    {session.auth_enabled ? <>
      <form className="decision-form" onSubmit={submit}>
        <label className="field">Replace bearer token
          <input type="password" autoComplete="off" value={token} maxLength={512}
            onChange={event => setToken(event.target.value)} placeholder="Enter a different token" />
        </label>
        <button type="submit" className="primary" disabled={!token.trim()}>Use token</button>
      </form>
      <div className="inline-actions">
        <button className="secondary" onClick={() => setAuthToken('')}>Sign out / clear token</button>
      </div>
    </> : <p className="quiet">Local mode uses the configured development principal. Set NOXALYT_AUTH_TOKENS to enable role-based bearer authentication.</p>}
  </div>;
}

function Shell({ session }: { session: Session }) {
  const location = useLocation();
  const pathname = location.pathname;
  const status = useResource<FeedStatus>('/status', pathname.startsWith('/cases') || pathname.startsWith('/alerts') || pathname.startsWith('/observations') || pathname === '/' ? 4000 : 0);
  const shadow = status.data?.mode === 'shadow';
  const [showAccess, setShowAccess] = useState(false);

  const casesActive = pathname === '/' || pathname.startsWith('/alerts') || pathname.startsWith('/observations') || pathname.startsWith('/cases');
  const knowledgeActive = pathname.startsWith('/knowledge');
  const intelligenceActive = pathname.startsWith('/graph-intelligence');
  const llmopsActive = pathname.startsWith('/llmops');
  const servingActive = pathname.startsWith('/serving');

  let content;
  if (knowledgeActive) {
    content = <KnowledgeView key={location.search} />;
  } else if (intelligenceActive) {
    content = <GraphIntelligenceView key={location.search} />;
  } else if (llmopsActive) {
    content = <LlmopsView />;
  } else if (servingActive) {
    content = <ServingView />;
  } else if (casesActive) {
    const [, base, rawId] = pathname.split('/');
    const kind = base === 'cases' || base === 'observations' ? base : 'alerts';
    const itemId = rawId ? decodeSegment(rawId) : '';
    content = <CasesView kind={kind} itemId={itemId} feedStatus={status.data} shadow={shadow} />;
  } else {
    content = <div className="page"><div className="panel empty">
      <p className="eyebrow">Unknown console route</p>
      <h1>Page not found</h1>
      <p>The requested console route <span className="mono">{pathname}</span> is not part of this workspace.</p>
      <div className="inline-actions">
        <button className="primary" onClick={() => navigate('/cases')}>Open Cases</button>
        <Link className="secondary button-link" to="/knowledge">Knowledge Graph</Link>
      </div>
    </div></div>;
  }

  return <SessionContext.Provider value={session}>
    <a className="skip" href="#main-content">Skip to workspace</a>
    <header className="topbar">
      <Link to="/cases" className="brand"><span className="brand-mark" aria-hidden="true">N</span> Noxalyt</Link>
      <nav aria-label="Primary navigation" className="primary-nav">
        <Link to="/cases" current={casesActive ? 'page' : undefined}>Cases</Link>
        <Link to="/knowledge" current={knowledgeActive ? 'page' : undefined}>Knowledge Graph</Link>
        <Link to="/graph-intelligence" current={intelligenceActive ? 'page' : undefined}>Graph Intelligence</Link>
        <Link to="/llmops" current={llmopsActive ? 'page' : undefined}>LLMOps & Audit</Link>
        <Link to="/serving" current={servingActive ? 'page' : undefined}>Inference</Link>
      </nav>
      <div className="session-block">
        <span className="console-label">Analyst console</span>
        <button className="session-badge" onClick={() => setShowAccess(value => !value)} aria-expanded={showAccess}>
          <span>{session.actor}</span>
          <Pill tone={session.role === 'admin' ? 'verified' : session.role === 'analyst' ? '' : 'attention'}>{session.role}</Pill>
          <span className="quiet">{session.auth_enabled ? 'auth on' : 'local'}</span>
        </button>
      </div>
    </header>
    {showAccess && <div className="access-wrap"><AccessPanel session={session} close={() => setShowAccess(false)} /></div>}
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
    <div id="main-content" className="app-main" tabIndex={-1}>{content}</div>
  </SessionContext.Provider>;
}

export function App() {
  const session = useResource<Session>('/session');
  if (session.errorStatus === 401) return <AccessGate rejected />;
  if (session.error) return <div className="auth-gate"><div className="auth-card panel">
    <p className="eyebrow">Console unavailable</p>
    <h1>Could not establish session</h1>
    <Notice error>{session.error}</Notice>
    <div className="inline-actions">
      <button className="primary" onClick={() => window.location.reload()}>Retry</button>
      <button className="secondary" onClick={() => { setAuthToken(''); window.location.reload(); }}>Clear stored token</button>
    </div>
  </div></div>;
  if (!session.data) return <div className="auth-gate"><div className="auth-card panel">
    <p className="eyebrow">Noxalyt</p>
    <h1>Establishing session…</h1>
    <Notice>Loading local role and permissions.</Notice>
  </div></div>;
  return <Shell session={session.data} />;
}
