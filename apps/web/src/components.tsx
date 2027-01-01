import { useEffect, useRef, type ReactNode } from 'react';
import { api, useResource } from './api';
import type { Evidence } from './types';

export function Notice({ children, error = false }: { children: ReactNode; error?: boolean }) {
  return <p className={error ? 'notice error' : 'notice'} role={error ? 'alert' : 'status'}>{children}</p>;
}

export function Pill({ children, tone = '' }: { children: ReactNode; tone?: string }) {
  return <span className={tone ? `pill ${tone}` : 'pill'}>{children}</span>;
}

export function JsonBlock({ value, label, open = false }: { value: unknown; label?: string; open?: boolean }) {
  const text = JSON.stringify(value, null, 2);
  if (value === null || value === undefined) return <span className="quiet">—</span>;
  if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
    return <span className="mono">{String(value)}</span>;
  }
  return <details className="json-block" open={open}>
    {label && <summary>{label}</summary>}
    <pre>{text}</pre>
  </details>;
}

export function EvidenceDrawer({ url, eventId, close }: { url: string; eventId: string; close: () => void }) {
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

export function refreshDelay(active: boolean, interval = 2500): number {
  return active ? interval : 0;
}

export async function postJson<T>(path: string, body?: unknown): Promise<T> {
  return api<T>(path, {
    method: 'POST',
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}
