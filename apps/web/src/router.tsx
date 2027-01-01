import { createContext, useContext, useEffect, useState, type MouseEvent, type ReactNode } from 'react';
import type { Session } from './types';

export const SessionContext = createContext<Session | null>(null);
export function useSession(): Session {
  const session = useContext(SessionContext);
  if (!session) throw new Error('Session context is missing.');
  return session;
}

export function navigate(path: string, { replace = false }: { replace?: boolean } = {}) {
  if (replace) history.replaceState(null, '', path);
  else history.pushState(null, '', path);
  window.dispatchEvent(new PopStateEvent('popstate'));
}

export function useLocation() {
  const [location, setLocation] = useState(() => ({
    pathname: window.location.pathname,
    search: window.location.search,
  }));
  useEffect(() => {
    const sync = () => setLocation({
      pathname: window.location.pathname,
      search: window.location.search,
    });
    window.addEventListener('popstate', sync);
    return () => window.removeEventListener('popstate', sync);
  }, []);
  return location;
}

export function Link({ to, children, className, current, title: titleText }: {
  to: string;
  children: ReactNode;
  className?: string;
  current?: 'page' | 'location';
  title?: string;
}) {
  function follow(event: MouseEvent<HTMLAnchorElement>) {
    if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    navigate(to);
  }
  return <a href={to} onClick={follow} className={className} aria-current={current} title={titleText}>{children}</a>;
}
