import { useEffect, useState } from 'react';

const TOKEN_KEY = 'noxalyt.auth.token';
let authRevision = 0;
const authListeners = new Set<() => void>();

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

export function getAuthToken(): string {
  try {
    return sessionStorage.getItem(TOKEN_KEY) || '';
  } catch {
    return '';
  }
}

export function setAuthToken(token: string) {
  try {
    if (token) sessionStorage.setItem(TOKEN_KEY, token);
    else sessionStorage.removeItem(TOKEN_KEY);
  } catch {
    // Session storage can be unavailable in hardened browser contexts.
  }
  authRevision += 1;
  authListeners.forEach(listener => listener());
}

export function useAuthRevision(): number {
  const [revision, setRevision] = useState(authRevision);
  useEffect(() => {
    const listener = () => setRevision(authRevision);
    authListeners.add(listener);
    return () => { authListeners.delete(listener); };
  }, []);
  return revision;
}

function errorMessage(body: unknown, status: number): string {
  if (body && typeof body === 'object' && 'detail' in body) {
    const detail = (body as { detail: unknown }).detail;
    if (typeof detail === 'string') return detail;
    if (Array.isArray(detail)) {
      const messages = detail
        .map(item => (item && typeof item === 'object' && 'msg' in item ? String((item as { msg: unknown }).msg) : ''))
        .filter(Boolean);
      if (messages.length) return messages.join('; ');
    }
  }
  return `Request failed (${status}).`;
}

export async function api<T>(path: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers);
  if (!headers.has('Accept')) headers.set('Accept', 'application/json');
  if (typeof options.body === 'string' && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  const token = getAuthToken();
  if (token) headers.set('Authorization', `Bearer ${token}`);
  const response = await fetch('/api' + path, { ...options, headers });
  if (!response.ok) {
    const body = await response.json().catch(() => null);
    throw new ApiError(response.status, errorMessage(body, response.status));
  }
  if (response.status === 204) return undefined as T;
  return response.json() as Promise<T>;
}

export type Result<T> = { data?: T; error?: string; errorStatus?: number };

export function useResource<T>(url: string | null, refresh = 0, nonce = 0): Result<T> & { url: string | null } {
  const [value, setValue] = useState<Result<T> & { url: string | null }>({ url: null });
  const authRevision = useAuthRevision();
  useEffect(() => {
    if (!url) return;
    const controller = new AbortController();
    let timer: number | undefined;
    async function update() {
      try {
        const data = await api<T>(url!, { signal: controller.signal });
        if (!controller.signal.aborted) setValue({ url, data });
      } catch (error) {
        if (!controller.signal.aborted) {
          setValue({
            url,
            error: (error as Error).message,
            errorStatus: error instanceof ApiError ? error.status : undefined,
          });
        }
      } finally {
        if (refresh && !controller.signal.aborted) timer = window.setTimeout(update, refresh);
      }
    }
    void update();
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [url, refresh, nonce, authRevision]);
  return url && value.url === url ? value : { url: null };
}
