export function RiskBadge({ level }: { level: string }) {
  const styles: Record<string, string> = {
    Low: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
    Medium: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    High: 'bg-orange-500/15 text-orange-300 border-orange-500/30',
    Critical: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
    open: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
    investigating: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    resolved: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    verified: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    corrupted: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
    success: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    denied: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
  };
  const cls = styles[level] || 'bg-slate-700 text-slate-200 border-slate-600';
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded-full text-xs font-medium border ${cls}`}>
      {level}
    </span>
  );
}
