import { useEffect, useState } from 'react';

export interface Health { online: boolean | null; ms: number | null; now: Date }

/** Polls the existing /api/health endpoint and times the round trip. */
export function useHealth(): Health {
  const [state, setState] = useState<{ online: boolean | null; ms: number | null }>({ online: null, ms: null });
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const check = () => {
      const start = performance.now();
      fetch('/api/health').then(
        (r) => setState({ online: r.ok, ms: Math.round(performance.now() - start) }),
        () => setState({ online: false, ms: null }),
      );
      setNow(new Date());
    };
    check();
    const timer = window.setInterval(check, 30_000);
    return () => window.clearInterval(timer);
  }, []);
  return { ...state, now };
}
