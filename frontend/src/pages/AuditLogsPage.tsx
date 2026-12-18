import { useCallback, useEffect, useState } from 'react';
import { CheckCircle2, ShieldAlert, ShieldCheck } from 'lucide-react';
import { apiRequest, ApiError } from '../api/client';
import { Layout } from '../components/Layout';
import { RiskBadge } from '../components/RiskBadge';
import type { AuditLogOut, AuditVerifyResponse } from '../types/api';

export function AuditLogsPage() {
  const [logs, setLogs] = useState<AuditLogOut[]>([]);
  const [verifyReport, setVerifyReport] = useState<AuditVerifyResponse | null>(null);
  const [actionFilter, setActionFilter] = useState('');
  const [tamperMsg, setTamperMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadLogs = useCallback(async () => {
    try {
      const qs = actionFilter ? `?action=${encodeURIComponent(actionFilter)}` : '';
      const data = await apiRequest<AuditLogOut[]>(`/audit/logs${qs}`);
      setLogs(data);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to load audit logs.');
    }
  }, [actionFilter]);

  useEffect(() => {
    void loadLogs();
  }, [loadLogs]);

  const handleVerify = async () => {
    setError(null);
    try {
      const report = await apiRequest<AuditVerifyResponse>('/audit/verify', { method: 'POST' });
      setVerifyReport(report);
      await loadLogs();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Verification failed.');
    }
  };

  const testDeleteGuard = async () => {
    setTamperMsg(null);
    try {
      await apiRequest('/audit/logs/1', { method: 'DELETE' });
    } catch (err) {
      if (err instanceof ApiError) {
        setTamperMsg(`Immutability Guard Enforced (HTTP ${err.status}): ${err.message} — Critical alert recorded.`);
        await loadLogs();
      }
    }
  };

  return (
    <Layout title="Tamper-Evident Cryptographic Audit Logs">
      <div className="space-y-4">
        <div className="p-4 rounded-xl bg-slate-900 border border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div className="text-xs text-slate-300 max-w-2xl">
            <strong className="text-white">HMAC-SHA256 Hash Chain + Append-Only Mirror:</strong> Each entry hashes the
            previous block&apos;s digest. <em>Limitation:</em> A hash chain alone cannot stop an attacker who owns the
            entire host OS/DB, so HospitalShield pairs it with blocked DELETE APIs, an external JSONL mirror, and
            isolated backups.
          </div>
          <div className="flex gap-2">
            <button onClick={() => void handleVerify()} className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold">
              <ShieldCheck className="w-4 h-4" />
              Verify Hash Chain
            </button>
            <button onClick={() => void testDeleteGuard()} className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-rose-950/60 border border-slate-700 text-xs text-rose-300">
              <ShieldAlert className="w-4 h-4" />
              Test Delete Guard
            </button>
          </div>
        </div>

        {verifyReport && (
          <div
            className={`p-3.5 rounded-xl border text-xs flex items-center justify-between ${
              verifyReport.valid
                ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-200'
                : 'bg-rose-500/10 border-rose-500/30 text-rose-200'
            }`}
          >
            <div className="flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 shrink-0" />
              <span>
                <strong>{verifyReport.valid ? 'CHAIN INTACT:' : 'TAMPER DETECTED:'}</strong> {verifyReport.message} (
                {verifyReport.checked_entries} DB entries, {verifyReport.mirror_entries} mirror entries, mirror sync:{' '}
                {verifyReport.mirror_in_sync ? 'Yes' : 'No'})
              </span>
            </div>
          </div>
        )}

        {tamperMsg && <div className="p-3 rounded-xl bg-amber-500/10 border border-amber-500/30 text-amber-200 text-xs">{tamperMsg}</div>}
        {error && <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-200 text-sm">{error}</div>}

        <div className="flex gap-2 max-w-md">
          <input
            value={actionFilter}
            onChange={(e) => setActionFilter(e.target.value)}
            placeholder="Filter by action (e.g. auth.login, record.update)..."
            className="flex-1 px-3 py-2 rounded-xl bg-slate-900 border border-slate-700 text-xs text-white"
          />
          <button onClick={() => void loadLogs()} className="px-3 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-xs text-white">
            Filter
          </button>
        </div>

        <div className="rounded-xl bg-slate-900 border border-slate-800 overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="uppercase text-slate-400 border-b border-slate-800 bg-slate-950/60">
              <tr>
                <th className="px-3 py-2.5">Seq #</th>
                <th className="px-3 py-2.5">User</th>
                <th className="px-3 py-2.5">Action</th>
                <th className="px-3 py-2.5">Resource</th>
                <th className="px-3 py-2.5">Result</th>
                <th className="px-3 py-2.5">Entry Hash (Prefix)</th>
                <th className="px-3 py-2.5">Timestamp</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800">
              {logs.map((l) => (
                <tr key={l.id} className="hover:bg-slate-800/30">
                  <td className="px-3 py-2 font-mono text-sky-300">#{l.sequence_no}</td>
                  <td className="px-3 py-2 text-slate-200">{l.username || 'system'}</td>
                  <td className="px-3 py-2 font-mono text-white">{l.action}</td>
                  <td className="px-3 py-2 text-slate-300">{l.resource_type}:{l.resource_id}</td>
                  <td className="px-3 py-2"><RiskBadge level={l.result} /></td>
                  <td className="px-3 py-2 font-mono text-slate-400" title={l.entry_hash}>{l.entry_hash.slice(0, 14)}...</td>
                  <td className="px-3 py-2 text-slate-400">{new Date(l.created_at).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </Layout>
  );
}
