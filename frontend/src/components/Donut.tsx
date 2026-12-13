export interface Segment { label: string; value: number; color: string }

/** SVG donut. Zero total draws an empty ring: no placeholder data. */
export function Donut({ segments, centerLabel, size = 150 }: { segments: Segment[]; centerLabel: string; size?: number }) {
  const total = segments.reduce((a, s) => a + s.value, 0);
  const r = 52; const c = 2 * Math.PI * r;
  let offset = 0;
  return (
    <div className="flex items-center gap-5">
      <svg width={size} height={size} viewBox="0 0 140 140" role="img" aria-label={`${centerLabel}: ${total}`}>
        <circle cx="70" cy="70" r={r} fill="none" stroke="#16213a" strokeWidth="16" />
        {total > 0 && segments.filter((s) => s.value > 0).map((s) => {
          const len = (s.value / total) * c;
          const el = <circle key={s.label} cx="70" cy="70" r={r} fill="none" stroke={s.color} strokeWidth="16" strokeDasharray={`${len} ${c - len}`} strokeDashoffset={-offset} transform="rotate(-90 70 70)" />;
          offset += len;
          return el;
        })}
        <text x="70" y="68" textAnchor="middle" className="fill-slate-100" style={{ fontSize: 26, fontWeight: 600 }}>{total}</text>
        <text x="70" y="86" textAnchor="middle" className="fill-slate-400" style={{ fontSize: 9, letterSpacing: 1 }}>{centerLabel.toUpperCase()}</text>
      </svg>
      <ul className="space-y-1.5 text-sm">
        {segments.map((s) => (
          <li key={s.label} className="flex items-center gap-2">
            <span className="h-2.5 w-2.5 rounded-full" style={{ background: s.color }} />
            <span className="text-slate-300">{s.label}</span>
            <span className="ml-auto pl-4 font-semibold tabular-nums text-slate-100">{s.value}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
