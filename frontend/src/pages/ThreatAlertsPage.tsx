import { useCallback, useEffect, useMemo, useState } from 'react';
import { HelpCircle, ShieldPlus } from 'lucide-react';
import { apiRequest, ApiError } from '../api/client';
import { Layout } from '../components/Layout';
import { RiskBadge } from '../components/RiskBadge';
import { TableControls } from '../components/TableControls';
import type { SecurityEventOut, UserOut } from '../types/api';
import { exportToCsv, exportToPrintablePdf } from '../utils/export';

interface RiskFactor {
  factor: string;
  weight: number;
  detail: string;
}

function parseFactors(raw?: string): RiskFactor[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

export function ThreatAlertsPage() {
  const [events, setEvents] = useState<SecurityEventOut[]>([]);
  const [analysts, setAnalysts] = useState<UserOut[]>([]);
  const [riskFilter, setRiskFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [search, setSearch] = useState('');
  const [sortBy, setSortBy] = useState('newest');
  const [page, setPage] = useState(1);
  const pageSize = 8;

  const [triageDrafts, setTriageDrafts] = useState<Record<number, { notes: string; analystId: number | '' }>>({});
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadEvents = useCallback(async () => {
    try {
      const params = new URLSearchParams();
      if (riskFilter) params.set('risk_level', riskFilter);
      if (statusFilter) params.set('status', statusFilter);
      const qs = params.toString() ? `?${params.toString()}` : '';
      const [evData, usersData] = await Promise.all([
        apiRequest<SecurityEventOut[]>(`/security/events${qs}`),
        apiRequest<UserOut[]>('/users'),
      ]);
      setEvents(evData);
      setAnalysts(usersData.filter((u) => u.is_active && (u.role === 'security_officer' || u.role === 'admin')));
      const drafts: Record<number, { notes: string; analystId: number | '' }> = {};
      evData.forEach((e) => {
        drafts[e.id] = { notes: e.triage_notes || '', analystId: e.assigned_analyst_id || '' };
      });
      setTriageDrafts(drafts);
      setPage(1);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to load alerts.');
    }
  }, [riskFilter, statusFilter]);

  useEffect(() => {
    void loadEvents();
  }, [loadEvents]);

  const filteredSorted = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = events.filter(
      (e) =>
        !q ||
        e.category.toLowerCase().includes(q) ||
        e.detection_reason.toLowerCase().includes(q) ||
        (e.username || '').toLowerCase().includes(q) ||
        e.event_uid.toLowerCase().includes(q)
    );
    if (sortBy === 'score_desc') {
      list.sort((a, b) => b.risk_score - a.risk_score);
    } else if (sortBy === 'oldest') {
      list.sort((a, b) => new Date(a.detected_at).getTime() - new Date(b.detected_at).getTime());
    } else {
      list.sort((a, b) => new Date(b.detected_at).getTime() - new Date(a.detected_at).getTime());
    }
    return list;
  }, [events, search, sortBy]);

  const paged = filteredSorted.slice((page - 1) * pageSize, page * pageSize);

  const saveTriage = async (ev: SecurityEventOut, nextStatus?: string) => {
    setError(null);
    setMessage(null);
    const draft = triageDrafts[ev.id] || { notes: '', analystId: '' };
    try {
      const updated = await apiRequest<SecurityEventOut>(`/security/events/${ev.id}`, {
        method: 'PATCH',
        body: JSON.stringify({
          status: nextStatus || ev.status,
          assigned_analyst_id: draft.analystId === '' ? null : Number(draft.analystId),
          triage_notes: draft.notes,
        }),
      });
      if (updated.tuning_applied) {
        setMessage(`Alert ${ev.event_uid} marked false positive. Auto-tuning applied: ${updated.tuning_applied}`);
      } else {
        setMessage(`Updated triage for ${ev.event_uid}.`);
      }
      await loadEvents();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to update event triage.');
    }
  };

  const escalateToIncident = async (ev: SecurityEventOut) => {
    setError(null);
    try {
      await apiRequest('/security/incidents', {
        method: 'POST',
        body: JSON.stringify({
          title: `Investigation: ${ev.category.replace(/_/g, ' ')}`,
          severity: ev.risk_level,
          summary: ev.detection_reason,
          event_ids: [ev.id],
        }),
      });
      setMessage(`Escalated ${ev.event_uid} to Incident Investigation.`);
      await loadEvents();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Escalation failed.');
    }
  };

  const exportRows = () =>
    filteredSorted.map((e) => [
      e.event_uid,
      e.risk_level,
      e.risk_score,
      e.category,
      e.username || 'N/A',
      e.source_ip,
      e.status,
      e.assigned_analyst_name || 'Unassigned',
      e.detection_reason,
      e.detected_at,
    ]);

  return (
    <Layout title="Threat Alerts & Triage Workbench">
      <div className="space-y-4">
        <div className="flex flex-wrap gap-2 items-center justify-between">
          <div className="flex flex-wrap gap-2">
            <input
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
              placeholder="Search alerts, user, UID..."
              className="px-3 py-2 rounded-xl bg-slate-900 border border-slate-700 text-xs text-white"
            />
            <select aria-label="Filter by risk level" value={riskFilter} onChange={(e) => setRiskFilter(e.target.value)} className="px-3 py-2 rounded-xl bg-slate-900 border border-slate-700 text-xs text-white">
              <option value="">All Risk Levels</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>
            <select aria-label="Filter by status" value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} className="px-3 py-2 rounded-xl bg-slate-900 border border-slate-700 text-xs text-white">
              <option value="">All Statuses</option>
              <option value="open">Open</option>
              <option value="investigating">Investigating</option>
              <option value="resolved">Resolved</option>
              <option value="false_positive">False Positive</option>
            </select>
          </div>
          <span className="text-xs text-slate-400">
            False-positive labels feed back into SecurityPolicy thresholds.
          </span>
        </div>

        <TableControls
          totalItems={filteredSorted.length}
          page={page}
          pageSize={pageSize}
          onPageChange={setPage}
          sortOptions={[
            { value: 'newest', label: 'Newest First' },
            { value: 'score_desc', label: 'Highest Risk Score' },
            { value: 'oldest', label: 'Oldest First' },
          ]}
          sortValue={sortBy}
          onSortChange={setSortBy}
          onExportCsv={() =>
            exportToCsv('hospitalshield-alerts.csv', ['UID', 'Risk', 'Score', 'Category', 'User', 'IP', 'Status', 'Analyst', 'Reason', 'Detected'], exportRows())
          }
          onExportPdf={() =>
            exportToPrintablePdf('Threat Alerts Report', ['UID', 'Risk', 'Score', 'Category', 'User', 'IP', 'Status', 'Analyst', 'Reason', 'Detected'], exportRows())
          }
        />

        {error && <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-200 text-sm">{error}</div>}
        {message && <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-200 text-sm">{message}</div>}

        <div className="space-y-3">
          {paged.map((ev) => {
            const factors = parseFactors(ev.risk_factors_json);
            const draft = triageDrafts[ev.id] || { notes: ev.triage_notes || '', analystId: ev.assigned_analyst_id || '' };
            return (
              <div key={ev.id} className="rounded-xl bg-slate-900 border border-slate-800 p-4 space-y-2.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <RiskBadge level={ev.risk_level} />
                    <span className="text-xs font-mono text-amber-300">Score {ev.risk_score}/100</span>
                    <span className="text-sm font-semibold text-white">{ev.category.replace(/_/g, ' ')}</span>
                    <span className="text-xs font-mono text-slate-400">{ev.event_uid}</span>
                    {(ev.occurrence_count || 1) > 1 && (
                      <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-200 text-[10px]">
                        Deduplicated x{ev.occurrence_count}
                      </span>
                    )}
                    {ev.is_simulated && (
                      <span className="px-2 py-0.5 rounded bg-violet-500/15 text-violet-300 text-[10px] border border-violet-500/30">
                        Simulation Lab
                      </span>
                    )}
                  </div>
                  <div className="text-xs text-slate-400">
                    Account: <span className="text-slate-200">{ev.username || 'N/A'}</span> • IP: {ev.source_ip} • Status:{' '}
                    <strong className="text-white">{ev.status}</strong>
                  </div>
                </div>

                <p className="text-xs text-slate-300">{ev.detection_reason}</p>

                {ev.unusual_summary && (
                  <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 text-xs flex items-start gap-2">
                    <HelpCircle className="w-3.5 h-3.5 text-sky-400 shrink-0 mt-0.5" />
                    <div>
                      <strong className="text-sky-300">Unusual for this user?</strong>{' '}
                      <span className="text-slate-300">{ev.unusual_summary}</span>
                    </div>
                  </div>
                )}

                {factors.length > 0 && (
                  <div className="flex flex-wrap gap-1.5">
                    {factors.map((f, idx) => (
                      <span key={idx} className="px-2 py-0.5 rounded bg-slate-800/80 border border-slate-700 text-[11px] text-slate-200">
                        {f.factor} (+{f.weight})
                      </span>
                    ))}
                  </div>
                )}

                <p className="text-xs text-sky-300"><strong>Recommended Response:</strong> {ev.recommended_response}</p>

                <div className="pt-2 border-t border-slate-800 grid sm:grid-cols-3 gap-2">
                  <select
                    aria-label={`Assign analyst for ${ev.event_uid}`}
                    value={draft.analystId}
                    onChange={(e) =>
                      setTriageDrafts((prev) => ({
                        ...prev,
                        [ev.id]: { ...draft, analystId: e.target.value ? Number(e.target.value) : '' },
                      }))
                    }
                    className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-white"
                  >
                    <option value="">Assign Analyst...</option>
                    {analysts.map((a) => (
                      <option key={a.id} value={a.id}>{a.full_name} ({a.role})</option>
                    ))}
                  </select>
                  <input
                    value={draft.notes}
                    onChange={(e) =>
                      setTriageDrafts((prev) => ({
                        ...prev,
                        [ev.id]: { ...draft, notes: e.target.value },
                      }))
                    }
                    placeholder="Analyst triage notes..."
                    className="sm:col-span-2 px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs text-white"
                  />
                </div>

                <div className="flex flex-wrap gap-2">
                  <button onClick={() => void saveTriage(ev, 'investigating')} className="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-sky-300">
                    Investigate &amp; Save
                  </button>
                  <button onClick={() => void saveTriage(ev, 'resolved')} className="px-2.5 py-1 rounded-lg bg-emerald-600/20 hover:bg-emerald-600/30 border border-emerald-500/30 text-xs text-emerald-200">
                    Mark Resolved
                  </button>
                  <button onClick={() => void saveTriage(ev, 'false_positive')} className="px-2.5 py-1 rounded-lg bg-amber-600/20 hover:bg-amber-600/30 border border-amber-500/30 text-xs text-amber-200">
                    False Positive (Tune Rule)
                  </button>
                  <button onClick={() => void escalateToIncident(ev)} className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-rose-600/20 hover:bg-rose-600/30 border border-rose-500/30 text-xs text-rose-200">
                    <ShieldPlus className="w-3.5 h-3.5" />
                    Escalate to Incident
                  </button>
                </div>
              </div>
            );
          })}
          {paged.length === 0 && (
            <div className="rounded-xl bg-slate-900 border border-slate-800 p-8 text-center text-sm text-slate-400">
              No threat alerts match the current filter.
            </div>
          )}
        </div>
      </div>
    </Layout>
  );
}
