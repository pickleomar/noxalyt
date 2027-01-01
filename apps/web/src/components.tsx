import { Copy, WrapText } from 'lucide-react';
import { useEffect, useState, type ReactNode } from 'react';
import { api, useResource } from './api';
import type { Evidence } from './types';

export function Notice({ children, error = false }: { children: ReactNode; error?: boolean }) {
  return (
    <p className={error ? 'notice error' : 'notice'} role={error ? 'alert' : 'status'}>
      {children}
    </p>
  );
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
  return (
    <details className="json-block" open={open}>
      {label && <summary>{label}</summary>}
      <RawText text={text} label={label || 'JSON'} />
    </details>
  );
}

export function CopyButton({ text, label }: { text: string; label: string }) {
  const [state, setState] = useState('');
  useEffect(() => {
    if (state) {
      const timer = setTimeout(() => setState(''), 1800);
      return () => clearTimeout(timer);
    }
  }, [state]);
  return (
    <button
      className="ghost"
      title={'Copy ' + label}
      aria-label={'Copy ' + label}
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text);
          setState('Copied');
        } catch {
          setState('Copy unavailable');
        }
      }}
    >
      {state || <Copy />}
    </button>
  );
}

export function RawText({ text, label }: { text: string; label: string }) {
  const [wrap, setWrap] = useState(true);
  const json = text.length < 32000 && /^[\s]*[\[{]/.test(text);
  return (
    <div>
      <div className="inline-actions">
        <button
          className="ghost"
          title="Wrap lines"
          aria-label="Wrap lines"
          aria-pressed={wrap}
          onClick={() => setWrap(!wrap)}
        >
          <WrapText />
        </button>
        <CopyButton text={text} label={label} />
      </div>
      <pre className={wrap ? 'wrap' : ''}>
        {json
          ? text.split(/("(?:[^"\\]|\\.)*"\s*:)/g).map((piece, i) =>
              i % 2 ? (
                <span key={i} className="json-key">
                  {piece}
                </span>
              ) : (
                piece
              ),
            )
          : text}
      </pre>
    </div>
  );
}

export function EvidenceRecord({ url, eventId }: { url: string; eventId: string }) {
  const result = useResource<Evidence>(url);
  return (
    <section>
      <h3>Raw log</h3>
      {result.error ? (
        <Notice error>{result.error}</Notice>
      ) : result.data ? (
        <RawText text={result.data.record} label="raw log" />
      ) : (
        <Notice>Loading evidence…</Notice>
      )}
      <details>
        <summary>Evidence ID & provenance</summary>
        <div className="inline-actions mono">
          {eventId}
          <CopyButton text={eventId} label="evidence ID" />
        </div>
        {result.data && (
          <p className="mono">
            {result.data.raw_ref.path} · line {result.data.raw_ref.line}
          </p>
        )}
      </details>
    </section>
  );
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
