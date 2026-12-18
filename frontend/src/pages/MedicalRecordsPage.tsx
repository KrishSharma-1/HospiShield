import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { Download, FileUp, History, Lock, Plus } from 'lucide-react';
import { apiDownloadBlob, apiRequest, ApiError } from '../api/client';
import { Layout } from '../components/Layout';
import { useAuth } from '../context/AuthContext';
import type { DocumentOut, PatientOut, RecordOut, RecordVersionOut } from '../types/api';

export function MedicalRecordsPage() {
  const { user } = useAuth();
  const [patients, setPatients] = useState<PatientOut[]>([]);
  const [records, setRecords] = useState<RecordOut[]>([]);
  const [documents, setDocuments] = useState<DocumentOut[]>([]);
  const [versions, setVersions] = useState<RecordVersionOut[]>([]);
  const [activeRecordId, setActiveRecordId] = useState<number | null>(null);
  const [editingRecord, setEditingRecord] = useState<RecordOut | null>(null);

  const [showNew, setShowNew] = useState(false);
  const [newPatientId, setNewPatientId] = useState<number>(0);
  const [newTitle, setNewTitle] = useState('');
  const [newDiagnosis, setNewDiagnosis] = useState('');
  const [newPrescription, setNewPrescription] = useState('');
  const [newTreatment, setNewTreatment] = useState('');

  const [editTreatment, setEditTreatment] = useState('');
  const [editDiagnosis, setEditDiagnosis] = useState('');
  const [editReason, setEditReason] = useState('');

  const [uploadPatientId, setUploadPatientId] = useState<number>(0);
  const [uploadFile, setUploadFile] = useState<File | null>(null);

  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const isDoctor = user?.role === 'doctor';
  const isNurse = user?.role === 'nurse';

  const loadData = useCallback(async () => {
    try {
      const [pats, recs, docs] = await Promise.all([
        apiRequest<PatientOut[]>('/patients'),
        apiRequest<RecordOut[]>('/records'),
        apiRequest<DocumentOut[]>('/documents'),
      ]);
      setPatients(pats);
      setRecords(recs);
      setDocuments(docs);
      if (pats.length > 0) {
        setNewPatientId((prev) => prev || pats[0].id);
        setUploadPatientId((prev) => prev || pats[0].id);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to load clinical records.');
    }
  }, []);

  useEffect(() => {
    void loadData();
  }, [loadData]);

  const handleCreateRecord = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setMessage(null);
    try {
      await apiRequest('/records', {
        method: 'POST',
        body: JSON.stringify({
          patient_id: newPatientId,
          record_type: 'diagnosis',
          title: newTitle,
          diagnosis: newDiagnosis,
          prescription: newPrescription,
          treatment_notes: newTreatment,
        }),
      });
      setShowNew(false);
      setNewTitle('');
      setNewDiagnosis('');
      setNewPrescription('');
      setNewTreatment('');
      setMessage('New clinical record created (Version 1 stored).');
      await loadData();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Record creation failed.');
    }
  };

  const handleUpdateRecord = async (e: FormEvent) => {
    e.preventDefault();
    if (!editingRecord) return;
    setError(null);
    setMessage(null);
    try {
      const body: Record<string, string> = {
        treatment_notes: editTreatment,
        change_reason: editReason,
      };
      if (isDoctor) {
        body.diagnosis = editDiagnosis;
      }
      await apiRequest(`/records/${editingRecord.id}`, {
        method: 'PATCH',
        body: JSON.stringify(body),
      });
      setEditingRecord(null);
      setEditReason('');
      setMessage('Record updated and immutable version snapshot saved.');
      await loadData();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Update failed.');
    }
  };

  const loadVersions = async (recordId: number) => {
    setActiveRecordId(recordId);
    try {
      const v = await apiRequest<RecordVersionOut[]>(`/records/${recordId}/versions`);
      setVersions(v);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to fetch version history.');
    }
  };

  const handleUpload = async (e: FormEvent) => {
    e.preventDefault();
    if (!uploadFile || !uploadPatientId) return;
    setError(null);
    setMessage(null);
    try {
      const form = new FormData();
      form.append('patient_id', String(uploadPatientId));
      form.append('file', uploadFile);
      await apiRequest('/documents/upload', { method: 'POST', body: form });
      setUploadFile(null);
      setMessage('Document validated, encrypted (AES-256-GCM), and stored in vault.');
      await loadData();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Upload rejected by security policy.');
    }
  };

  const handleDownload = async (doc: DocumentOut) => {
    setError(null);
    try {
      await apiDownloadBlob(`/documents/${doc.id}/download`, doc.original_filename);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Download failed.');
    }
  };

  return (
    <Layout title="Medical Records & Encrypted Document Vault">
      <div className="space-y-6">
        {error && <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-200 text-sm">{error}</div>}
        {message && <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-200 text-sm">{message}</div>}

        <div className="flex items-center justify-between">
          <div className="text-xs text-slate-400">
            All clinical reads, edits, and downloads are logged and evaluated for insider misuse or bulk exfiltration.
          </div>
          {isDoctor && (
            <button
              onClick={() => setShowNew((v) => !v)}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold"
            >
              <Plus className="w-4 h-4" />
              New Clinical Record
            </button>
          )}
        </div>

        {showNew && isDoctor && (
          <form onSubmit={handleCreateRecord} className="rounded-xl bg-slate-900 border border-slate-800 p-5 grid sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Assigned Patient</label>
              <select value={newPatientId} onChange={(e) => setNewPatientId(Number(e.target.value))} className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white">
                {patients.map((p) => (
                  <option key={p.id} value={p.id}>{p.mrn} — {p.full_name}</option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Record Title</label>
              <input required value={newTitle} onChange={(e) => setNewTitle(e.target.value)} placeholder="Cardiac Assessment" className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white" />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Diagnosis (Synthetic)</label>
              <textarea required value={newDiagnosis} onChange={(e) => setNewDiagnosis(e.target.value)} rows={2} className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white" />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Prescription (Synthetic)</label>
              <textarea required value={newPrescription} onChange={(e) => setNewPrescription(e.target.value)} rows={2} className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white" />
            </div>
            <div className="sm:col-span-2">
              <label className="block text-xs text-slate-400 mb-1">Treatment Notes</label>
              <textarea required value={newTreatment} onChange={(e) => setNewTreatment(e.target.value)} rows={2} className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white" />
            </div>
            <div className="sm:col-span-2 flex justify-end">
              <button type="submit" className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-sm font-medium">
                Save Record (v1)
              </button>
            </div>
          </form>
        )}

        {editingRecord && (
          <form onSubmit={handleUpdateRecord} className="rounded-xl bg-slate-900 border border-sky-500/40 p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-white">Update Record: {editingRecord.title}</h3>
              <button type="button" onClick={() => setEditingRecord(null)} className="text-xs text-slate-400 hover:text-white">Cancel</button>
            </div>
            {isDoctor && (
              <div>
                <label className="block text-xs text-slate-400 mb-1">Diagnosis</label>
                <textarea required value={editDiagnosis} onChange={(e) => setEditDiagnosis(e.target.value)} rows={2} className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white" />
              </div>
            )}
            <div>
              <label className="block text-xs text-slate-400 mb-1">Treatment Notes / Observations</label>
              <textarea required value={editTreatment} onChange={(e) => setEditTreatment(e.target.value)} rows={2} className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white" />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Reason for Modification (Audit Trail)</label>
              <input required value={editReason} onChange={(e) => setEditReason(e.target.value)} placeholder="e.g. Updated ward vitals" className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white" />
            </div>
            <button type="submit" className="px-4 py-2 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold">
              Commit New Version
            </button>
          </form>
        )}

        {/* Records list */}
        <div className="grid gap-4">
          {records.map((r) => (
            <div key={r.id} className="rounded-xl bg-slate-900 border border-slate-800 p-5">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <div className="text-xs font-mono text-sky-400">{r.patient_mrn} • {r.patient_name}</div>
                  <h3 className="text-base font-semibold text-white mt-0.5">{r.title}</h3>
                </div>
                <div className="flex items-center gap-2">
                  <span className="px-2.5 py-0.5 rounded-full text-xs bg-slate-800 text-slate-200 border border-slate-700">
                    Version {r.current_version}
                  </span>
                  <button
                    onClick={() => void loadVersions(r.id)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-200"
                  >
                    <History className="w-3.5 h-3.5" />
                    History
                  </button>
                  {(isDoctor || isNurse) && (
                    <button
                      onClick={() => {
                        setEditingRecord(r);
                        setEditDiagnosis(r.diagnosis);
                        setEditTreatment(r.treatment_notes);
                      }}
                      className="px-2.5 py-1 rounded-lg bg-sky-600/20 hover:bg-sky-600/30 border border-sky-500/30 text-xs text-sky-300"
                    >
                      {isNurse ? 'Add Observation' : 'Edit'}
                    </button>
                  )}
                </div>
              </div>
              <div className="mt-3 grid md:grid-cols-3 gap-3 text-xs">
                <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                  <span className="text-slate-400 block mb-1">Diagnosis</span>
                  <span className="text-slate-200">{r.diagnosis}</span>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                  <span className="text-slate-400 block mb-1">Prescription</span>
                  <span className="text-slate-200">{r.prescription}</span>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                  <span className="text-slate-400 block mb-1">Treatment Notes</span>
                  <span className="text-slate-200">{r.treatment_notes}</span>
                </div>
              </div>
            </div>
          ))}
        </div>

        {/* Version History Panel */}
        {activeRecordId && (
          <div className="rounded-xl bg-slate-900 border border-slate-700 p-5">
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-semibold text-white">Immutable Version History (Record #{activeRecordId})</h3>
              <button onClick={() => setActiveRecordId(null)} className="text-xs text-slate-400 hover:text-white">Close</button>
            </div>
            <div className="space-y-2">
              {versions.map((v) => (
                <div key={v.id} className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-xs">
                  <div className="flex justify-between text-sky-300 font-semibold">
                    <span>Version {v.version_number} — {v.change_reason}</span>
                    <span className="text-slate-400">{v.modified_by_name} • {new Date(v.created_at).toLocaleString()}</span>
                  </div>
                  <pre className="mt-1.5 text-slate-300 whitespace-pre-wrap font-mono text-[11px]">{v.snapshot_json}</pre>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Encrypted Medical Documents */}
        <div className="rounded-xl bg-slate-900 border border-slate-800 p-5 space-y-4">
          <div className="flex items-center gap-2">
            <Lock className="w-4 h-4 text-emerald-400" />
            <h2 className="text-sm font-semibold text-white">Encrypted Medical Document Vault (AES-256-GCM)</h2>
          </div>

          {isDoctor && (
            <form onSubmit={handleUpload} className="flex flex-wrap items-center gap-3 p-3 rounded-xl bg-slate-950 border border-slate-800">
              <select value={uploadPatientId} onChange={(e) => setUploadPatientId(Number(e.target.value))} className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-white">
                {patients.map((p) => (
                  <option key={p.id} value={p.id}>{p.mrn} — {p.full_name}</option>
                ))}
              </select>
              <input
                type="file"
                onChange={(e) => setUploadFile(e.target.files?.[0] || null)}
                className="text-xs text-slate-300"
              />
              <button type="submit" disabled={!uploadFile} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white text-xs font-medium">
                <FileUp className="w-3.5 h-3.5" />
                Validate &amp; Encrypt Upload
              </button>
            </form>
          )}

          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="uppercase text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2 pr-4">Filename</th>
                  <th className="py-2 pr-4">Patient MRN</th>
                  <th className="py-2 pr-4">Size</th>
                  <th className="py-2 pr-4">SHA-256</th>
                  <th className="py-2">Download</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {documents.map((d) => (
                  <tr key={d.id}>
                    <td className="py-2.5 pr-4 text-white font-medium">{d.original_filename}</td>
                    <td className="py-2.5 pr-4 font-mono text-sky-300">{d.patient_mrn}</td>
                    <td className="py-2.5 pr-4 text-slate-400">{d.file_size_bytes} B</td>
                    <td className="py-2.5 pr-4 font-mono text-slate-400">{d.sha256_hash.slice(0, 16)}...</td>
                    <td className="py-2.5">
                      <button onClick={() => void handleDownload(d)} className="inline-flex items-center gap-1 text-sky-400 hover:underline">
                        <Download className="w-3.5 h-3.5" />
                        Decrypt &amp; Download
                      </button>
                    </td>
                  </tr>
                ))}
                {documents.length === 0 && (
                  <tr>
                    <td colSpan={5} className="py-4 text-center text-slate-400">No encrypted documents uploaded yet.</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </Layout>
  );
}
