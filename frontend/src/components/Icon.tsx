const PATHS = {
  home: 'M3 11l9-8 9 8M5 10v10h5v-6h4v6h5V10', play: 'M7 4l13 8-13 8z', clock: 'M12 7v5l4 2M21 12a9 9 0 11-18 0 9 9 0 0118 0z',
  target: 'M12 2v4m0 12v4M2 12h4m12 0h4M19 12a7 7 0 11-14 0 7 7 0 0114 0z', spark: 'M12 3l2 7 7 2-7 2-2 7-2-7-7-2 7-2z',
  db: 'M4 6c0-4 16-4 16 0s-16 4-16 0zm0 0v12c0 4 16 4 16 0V6M4 12c0 4 16 4 16 0', code: 'M8 7l-5 5 5 5m8-10l5 5-5 5',
  shield: 'M12 3l8 3v6c0 5-4 8-8 9-4-1-8-4-8-9V6zM8 12l3 3 5-6', bug: 'M8 9a4 4 0 018 0v6a4 4 0 01-8 0zM3 8l5 3m13-3l-5 3M3 14h5m8 0h5M4 20l5-3m11 3l-5-3',
  screen: 'M3 4h18v12H3zM8 21h8m-4-5v5', cloud: 'M7 18a5 5 0 010-10 6 6 0 0111 2 4 4 0 01-1 8z',
};
export type IconName = keyof typeof PATHS;
export function Icon({ name, className = 'h-5 w-5' }: { name: IconName; className?: string }) {
  return <svg className={`shrink-0 ${className}`} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden><path d={PATHS[name]} /></svg>;
}
