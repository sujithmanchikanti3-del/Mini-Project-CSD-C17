import { useEffect, useState } from 'react';

export type Route =
  | { page: 'overview' }
  | { page: 'upload' }
  | { page: 'assessment'; id?: string }
  | { page: 'ai'; id?: string }
  | { page: 'reports' };

export function parseHash(hash: string): Route {
  const parts = hash.replace(/^#\/?/, '').split('/').filter(Boolean);
  const [p, id] = parts;
  const safeId = id && /^[0-9a-f-]{36}$/i.test(id) ? id : undefined;
  if (p === 'upload') return { page: 'upload' };
  if (p === 'assessment') return { page: 'assessment', id: safeId };
  if (p === 'ai') return { page: 'ai', id: safeId };
  if (p === 'reports') return { page: 'reports' };
  return { page: 'overview' };
}

export function useRoute(): Route {
  const [route, setRoute] = useState<Route>(() => parseHash(window.location.hash));
  useEffect(() => {
    const on = () => setRoute(parseHash(window.location.hash));
    window.addEventListener('hashchange', on);
    return () => window.removeEventListener('hashchange', on);
  }, []);
  return route;
}

export const go = (path: string) => { window.location.hash = path; };
