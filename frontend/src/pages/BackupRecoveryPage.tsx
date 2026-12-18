import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { CheckCircle2, DatabaseBackup, RotateCcw, ShieldCheck } from 'lucide-react';
import { apiRequest, ApiError } from '../api/client';
import { Layout } from '../components/Layout';
import { RiskBadge } from '../components/RiskBadge';
import type { BackupOut, RestoreResponse } from '../types/api';

export function BackupRecoveryPage() {
  const [backups, setBackups] = useState<BackupOut[]>([]);
  const [notes, setNotes] = useState('Scheduled administrator encrypted snapshot');
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadBackups = useCallback(async () => {
    try {
      const data = await apiRequest<BackupOut[]>('/backups');
      setBackups(data);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to load backups.');
    }
  }, []);

  useEffect(() => {
    void loadBackups();
  }, [loadBackups]);

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setMessage(null);
    try {
      await apiRequest('/backups', {
        method: 'POST',
        body: JSON.stringify({ notes }),
      });
      setMessage('Encrypted backup snapshot created and verified in isolated storage.');
      await loadBackups();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Backup creation failed.');
    }
  };

  const handleVerify = async (versionId: number) => {
    setError(null);
    setMessage(null);
    try {
      const v = await apiRequest<{ version_label: string; verification_status: string }>(`/backups/${versionId}/verify`, {
        method: 'POST',
      });
      setMessage(`Backup ${v.version_label} integrity status: ${v.verification_status}.`);
      await loadBackups();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Verification failed.');
    }
  };

  const handleRestore = async (versionId: number) => {
    setError(null);
    setMessage(null);
    try {
      const res = await apiRequest<RestoreResponse>(`/backups/${versionId}/restore`, {
        method: 'POST',
      });
      setMessage(
        `${res.message} (Records restored: ${res.records_restored}, Documents restored: ${res.documents_restored})`
      );
      await loadBackups();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Restore failed.');
    }
  };

  return (
    <Layout title="Isolated Backup & Ransomware Recovery">
      <div className="space-y-6">
        <div className="p-4 rounded-xl bg-slate-900 border border-slate-800 text-xs text-slate-300">
          Backups are encrypted (AES-256-GCM), checksummed (SHA-256), and stored in a logically isolated backup
          directory separated from clinical uploads. Restoring a snapshot never deletes or overwrites available backups.
        </div>

        {error && <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-200 text-sm">{error}</div>}
        {message && (
          <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-200 text-sm flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 shrink-0" />
            <span>{message}</span>
          </div>
        )}

        <form onSubmit={handleCreate} className="rounded-xl bg-slate-900 border border-slate-800 p-4 flex flex-wrap gap-3 items-center">
          <input
            required
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            className="flex-1 min-w-[240px] px-3 py-2 rounded-xl bg-slate-950 border border-slate-700 text-xs text-white"
            placeholder="Backup snapshot notes..."
          />
          <button type="submit" className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold">
            <DatabaseBackup className="w-4 h-4" />
            Create Encrypted Backup
          </button>
        </form>

        <div className="space-y-4">
          {backups.map((b) => (
            <div key={b.id} className="rounded-xl bg-slate-900 border border-slate-800 p-5 space-y-3">
              <div className="flex flex-wrap justify-between gap-2 text-xs">
                <div>
                  <span className="font-mono text-sky-400 font-semibold">{b.backup_uid}</span>
                  <span className="text-slate-300 ml-2">{b.notes}</span>
                </div>
                <span className="text-slate-400">{new Date(b.created_at).toLocaleString()}</span>
              </div>
              {b.versions.map((v) => (
                <div key={v.id} className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 flex flex-wrap items-center justify-between gap-3">
                  <div className="space-y-1 text-xs">
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-white font-semibold">{v.version_label}</span>
                      <RiskBadge level={v.verification_status} />
                      {v.is_encrypted && <span className="text-emerald-400">AES-GCM Encrypted</span>}
                    </div>
                    <div className="text-slate-400">
                      Records: {v.record_count} • Docs: {v.document_count} • SHA-256: <span className="font-mono">{v.sha256_checksum.slice(0, 18)}...</span>
                    </div>
                  </div>
                  <div className="flex gap-2">
                    <button onClick={() => void handleVerify(v.id)} className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200">
                      <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                      Verify Integrity
                    </button>
                    <button onClick={() => void handleRestore(v.id)} className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-amber-600/20 hover:bg-amber-600/30 border border-amber-500/30 text-xs text-amber-200">
                      <RotateCcw className="w-3.5 h-3.5" />
                      Safe Restore
                    </button>
                  </div>
                </div>
              ))}
            </div>
          ))}
        </div>
      </div>
    </Layout>
  );
}
