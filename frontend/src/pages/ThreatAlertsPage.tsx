import { useCallback, useEffect, useState } from 'react';
import { ShieldPlus } from 'lucide-react';
import { apiRequest, ApiError } from '../api/client';
import { Layout } from '../components/Layout';
import { RiskBadge } from '../components/RiskBadge';
import type { SecurityEventOut } from '../types/api';

export function ThreatAlertsPage() {
  const [events, setEvents] = useState<SecurityEventOut[]>([]);
  const [riskFilter, setRiskFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadEvents = useCallback(async () => {
    try {
      const params = new URLSearchParams();
      if (riskFilter) params.set('risk_level', riskFilter);
      if (statusFilter) params.set('status', statusFilter);
      const qs = params.toString() ? `?${params.toString()}` : '';
      const data = await apiRequest<SecurityEventOut[]>(`/security/events${qs}`);
      setEvents(data);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to load alerts.');
    }
  }, [riskFilter, statusFilter]);

  useEffect(() => {
    void loadEvents();
  }, [loadEvents]);

  const updateStatus = async (id: number, status: string) => {
    try {
      await apiRequest(`/security/events/${id}`, {
        method: 'PATCH',
        body: JSON.stringify({ status }),
      });
      await loadEvents();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to update event.');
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

  return (
    <Layout title="Threat Alerts & Suspicious Activity Feed">
      <div className="space-y-4">
        <div className="flex flex-wrap gap-3 items-center justify-between">
          <div className="flex gap-2">
            <select value={riskFilter} onChange={(e) => setRiskFilter(e.target.value)} className="px-3 py-2 rounded-xl bg-slate-900 border border-slate-700 text-xs text-white">
              <option value="">All Risk Levels</option>
              <option value="Critical">Critical</option>
              <option value="High">High</option>
              <option value="Medium">Medium</option>
              <option value="Low">Low</option>
            </select>
            <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} className="px-3 py-2 rounded-xl bg-slate-900 border border-slate-700 text-xs text-white">
              <option value="">All Statuses</option>
              <option value="open">Open</option>
              <option value="acknowledged">Acknowledged</option>
              <option value="investigating">Investigating</option>
              <option value="false_positive">False Positive</option>
              <option value="resolved">Resolved</option>
            </select>
          </div>
          <span className="text-xs text-slate-400">
            Note: Detections indicate suspicious patterns for review, not automatic proof of malicious intent.
          </span>
        </div>

        {error && <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-200 text-sm">{error}</div>}
        {message && <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-200 text-sm">{message}</div>}

        <div className="space-y-3">
          {events.map((ev) => (
            <div key={ev.id} className="rounded-xl bg-slate-900 border border-slate-800 p-4 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <RiskBadge level={ev.risk_level} />
                  <span className="text-sm font-semibold text-white">{ev.category.replace(/_/g, ' ')}</span>
                  <span className="text-xs font-mono text-slate-400">{ev.event_uid}</span>
                  {ev.is_simulated && (
                    <span className="px-2 py-0.5 rounded bg-violet-500/15 text-violet-300 text-[10px] border border-violet-500/30">
                      Simulation Lab
                    </span>
                  )}
                </div>
                <div className="text-xs text-slate-400">
                  Account: <span className="text-slate-200">{ev.username || 'N/A'}</span> • IP: {ev.source_ip} • Status: <strong className="text-white">{ev.status}</strong>
                </div>
              </div>
              <p className="text-xs text-slate-300">{ev.detection_reason}</p>
              <p className="text-xs text-sky-300"><strong>Recommended Response:</strong> {ev.recommended_response}</p>
              <div className="pt-2 flex flex-wrap gap-2">
                <button onClick={() => void updateStatus(ev.id, 'acknowledged')} className="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200">
                  Acknowledge
                </button>
                <button onClick={() => void updateStatus(ev.id, 'false_positive')} className="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-amber-300">
                  Mark False Positive
                </button>
                <button onClick={() => void escalateToIncident(ev)} className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-rose-600/20 hover:bg-rose-600/30 border border-rose-500/30 text-xs text-rose-200">
                  <ShieldPlus className="w-3.5 h-3.5" />
                  Escalate to Incident
                </button>
              </div>
            </div>
          ))}
          {events.length === 0 && (
            <div className="rounded-xl bg-slate-900 border border-slate-800 p-8 text-center text-sm text-slate-400">
              No threat alerts match the current filter.
            </div>
          )}
        </div>
      </div>
    </Layout>
  );
}
