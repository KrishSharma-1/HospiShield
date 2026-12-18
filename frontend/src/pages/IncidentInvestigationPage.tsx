import { useCallback, useEffect, useState } from 'react';
import { apiRequest, ApiError } from '../api/client';
import { Layout } from '../components/Layout';
import { RiskBadge } from '../components/RiskBadge';
import type { IncidentOut, UserOut } from '../types/api';

export function IncidentInvestigationPage() {
  const [incidents, setIncidents] = useState<IncidentOut[]>([]);
  const [officers, setOfficers] = useState<UserOut[]>([]);
  const [selected, setSelected] = useState<IncidentOut | null>(null);
  const [status, setStatus] = useState<'open' | 'investigating' | 'resolved'>('investigating');
  const [assignedId, setAssignedId] = useState<number | ''>('');
  const [invNotes, setInvNotes] = useState('');
  const [resNotes, setResNotes] = useState('');
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    try {
      const [incs, users] = await Promise.all([
        apiRequest<IncidentOut[]>('/security/incidents'),
        apiRequest<UserOut[]>('/users'),
      ]);
      setIncidents(incs);
      setOfficers(users.filter((u) => u.is_active && (u.role === 'security_officer' || u.role === 'admin')));
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to load incidents.');
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const openEditor = (inc: IncidentOut) => {
    setSelected(inc);
    setStatus(inc.status);
    setAssignedId(inc.assigned_officer_id || '');
    setInvNotes(inc.investigation_notes);
    setResNotes(inc.resolution_notes);
    setMessage(null);
  };

  const saveIncident = async () => {
    if (!selected) return;
    setError(null);
    try {
      await apiRequest(`/security/incidents/${selected.id}`, {
        method: 'PATCH',
        body: JSON.stringify({
          status,
          assigned_officer_id: assignedId === '' ? null : Number(assignedId),
          investigation_notes: invNotes,
          resolution_notes: resNotes,
        }),
      });
      setMessage(`Incident ${selected.incident_uid} updated.`);
      setSelected(null);
      await loadData();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to update incident.');
    }
  };

  return (
    <Layout title="Incident Investigation & Case Management">
      <div className="space-y-6">
        {error && <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-200 text-sm">{error}</div>}
        {message && <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-200 text-sm">{message}</div>}

        {selected && (
          <div className="rounded-xl bg-slate-900 border border-sky-500/40 p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-white">Investigating {selected.incident_uid}: {selected.title}</h2>
              <button onClick={() => setSelected(null)} className="text-xs text-slate-400 hover:text-white">Close</button>
            </div>
            <div className="grid sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs text-slate-400 mb-1">Incident Status</label>
                <select value={status} onChange={(e) => setStatus(e.target.value as typeof status)} className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white">
                  <option value="open">Open</option>
                  <option value="investigating">Under Investigation</option>
                  <option value="resolved">Resolved</option>
                </select>
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Assigned Security Officer</label>
                <select value={assignedId} onChange={(e) => setAssignedId(e.target.value ? Number(e.target.value) : '')} className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white">
                  <option value="">Unassigned</option>
                  {officers.map((o) => (
                    <option key={o.id} value={o.id}>{o.full_name} ({o.role})</option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Investigation Notes</label>
                <textarea value={invNotes} onChange={(e) => setInvNotes(e.target.value)} rows={3} className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white" />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Resolution / Containment Notes</label>
                <textarea value={resNotes} onChange={(e) => setResNotes(e.target.value)} rows={3} className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white" />
              </div>
            </div>
            <button onClick={() => void saveIncident()} className="px-4 py-2 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold">
              Save Investigation Update
            </button>
          </div>
        )}

        <div className="space-y-3">
          {incidents.map((inc) => (
            <div key={inc.id} className="rounded-xl bg-slate-900 border border-slate-800 p-4 flex flex-wrap items-start justify-between gap-4">
              <div className="space-y-1 max-w-3xl">
                <div className="flex items-center gap-2">
                  <RiskBadge level={inc.severity} />
                  <RiskBadge level={inc.status} />
                  <span className="text-xs font-mono text-slate-400">{inc.incident_uid}</span>
                </div>
                <h3 className="text-sm font-semibold text-white">{inc.title}</h3>
                <p className="text-xs text-slate-300">{inc.summary}</p>
                {inc.investigation_notes && (
                  <p className="text-xs text-slate-400"><strong>Notes:</strong> {inc.investigation_notes}</p>
                )}
                <div className="text-[11px] text-slate-400">
                  Officer: {inc.assigned_officer_name || 'Unassigned'} • Linked Events: {inc.linked_event_ids.length}
                </div>
              </div>
              <button onClick={() => openEditor(inc)} className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-sky-300 font-medium">
                Triage / Update
              </button>
            </div>
          ))}
          {incidents.length === 0 && (
            <div className="rounded-xl bg-slate-900 border border-slate-800 p-8 text-center text-sm text-slate-400">
              No incidents logged. Critical events or escalated alerts appear here.
            </div>
          )}
        </div>
      </div>
    </Layout>
  );
}
