import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  DatabaseBackup,
  FileLock2,
  ShieldAlert,
  ShieldCheck,
  UserCheck,
  Users,
} from 'lucide-react';
import { apiRequest } from '../api/client';
import { Layout } from '../components/Layout';
import { RiskBadge } from '../components/RiskBadge';
import { useAuth } from '../context/AuthContext';
import type { DashboardResponse, PatientOut, RecordOut } from '../types/api';

function StatCard({ label, value, sub, icon }: { label: string; value: string | number; sub?: string; icon: React.ReactNode }) {
  return (
    <div className="rounded-xl bg-slate-900 border border-slate-800 p-4">
      <div className="flex items-center justify-between text-slate-400 text-xs font-medium">
        <span>{label}</span>
        {icon}
      </div>
      <div className="mt-2 text-2xl font-bold text-white">{value}</div>
      {sub && <div className="mt-1 text-xs text-slate-400">{sub}</div>}
    </div>
  );
}

export function AdminDashboardPage() {
  const [data, setData] = useState<DashboardResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setLoading(true);
    apiRequest<DashboardResponse>('/security/dashboard')
      .then(setData)
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  }, []);

  return (
    <Layout title="Administrator Security & Operations Dashboard">
      {loading && <p className="text-sm text-slate-400 mb-4">Loading administrator telemetry...</p>}
      {error && <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-200 text-sm mb-4">{error}</div>}
      {data && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <StatCard label="Registered Staff" value={`${data.active_users} / ${data.total_users}`} sub="Active vs total accounts" icon={<Users className="w-4 h-4 text-sky-400" />} />
            <StatCard label="Synthetic Patients" value={data.total_patients} sub={`${data.total_records} medical records`} icon={<FileLock2 className="w-4 h-4 text-emerald-400" />} />
            <StatCard label="High / Critical Alerts" value={data.high_risk_alerts} sub={`${data.open_incidents} open incidents`} icon={<ShieldAlert className="w-4 h-4 text-rose-400" />} />
            <StatCard
              label="Backup & Audit Status"
              value={data.audit_chain_valid ? 'Chain Valid' : 'Tamper Alert'}
              sub={`Latest backup: ${data.latest_backup_status}`}
              icon={<DatabaseBackup className="w-4 h-4 text-amber-400" />}
            />
          </div>

          <div className="grid lg:grid-cols-2 gap-6">
            <div className="rounded-xl bg-slate-900 border border-slate-800 p-5">
              <div className="flex items-center justify-between mb-3">
                <h2 className="text-sm font-semibold text-white">Top Risky Users</h2>
                <Link to="/security/monitoring" className="text-xs text-sky-400 hover:underline">Security Monitoring</Link>
              </div>
              <div className="space-y-2">
                {(!data.top_risky_users || data.top_risky_users.length === 0) && (
                  <p className="text-xs text-slate-400">No elevated user risk scores recorded.</p>
                )}
                {data.top_risky_users?.map((u) => (
                  <div key={u.user_id} className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between text-xs">
                    <div>
                      <span className="font-medium text-white">{u.username}</span>{' '}
                      <span className="text-slate-400">({u.role})</span>
                    </div>
                    <div className="text-amber-300 font-semibold">
                      Score {u.total_risk_score} • {u.event_count} events
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {data.system_health && (
              <div className="rounded-xl bg-slate-900 border border-slate-800 p-5">
                <div className="flex items-center justify-between mb-3">
                  <h2 className="text-sm font-semibold text-white">System Health &amp; Controls Status</h2>
                  <span className={`px-2 py-0.5 rounded-full text-xs font-medium ${data.audit_chain_valid ? 'bg-emerald-500/20 text-emerald-300' : 'bg-rose-500/20 text-rose-300'}`}>
                    Audit Chain: {data.system_health.audit_chain}
                  </span>
                </div>
                <div className="grid grid-cols-2 gap-3 text-xs">
                  <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                    <div className="text-slate-400">Database</div>
                    <div className="text-white font-medium mt-0.5">{data.system_health.database}</div>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                    <div className="text-slate-400">Rate Limiter</div>
                    <div className="text-white font-medium mt-0.5">{data.system_health.rate_limiter}</div>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                    <div className="text-slate-400">Audit Chain</div>
                    <div className="text-white font-medium mt-0.5">{data.system_health.audit_chain}</div>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                    <div className="text-slate-400">Latest Backup</div>
                    <div className="text-white font-medium mt-0.5">{data.system_health.backup_status}</div>
                  </div>
                </div>
              </div>
            )}
          </div>

          <div className="grid lg:grid-cols-2 gap-6">
            <div className="rounded-xl bg-slate-900 border border-slate-800 p-5">
              <div className="flex items-center justify-between mb-3">
                <h2 className="text-sm font-semibold text-white">Recent Security Incidents</h2>
                <Link to="/security/incidents" className="text-xs text-sky-400 hover:underline">Manage All</Link>
              </div>
              <div className="space-y-2.5">
                {data.recent_incidents.length === 0 && <p className="text-xs text-slate-400">No active incidents recorded.</p>}
                {data.recent_incidents.map((inc) => (
                  <div key={inc.id} className="p-3 rounded-lg bg-slate-950 border border-slate-800 flex items-start justify-between gap-3">
                    <div>
                      <div className="text-sm font-medium text-white">{inc.title}</div>
                      <div className="text-xs text-slate-400 mt-0.5">{inc.incident_uid} • {inc.summary.slice(0, 90)}</div>
                    </div>
                    <RiskBadge level={inc.status} />
                  </div>
                ))}
              </div>
            </div>

            <div className="rounded-xl bg-slate-900 border border-slate-800 p-5">
              <div className="flex items-center justify-between mb-3">
                <h2 className="text-sm font-semibold text-white">Quick Administrative Controls</h2>
                <Link to="/security/monitoring" className="text-xs text-sky-400 hover:underline">Full Telemetry</Link>
              </div>
              <div className="grid sm:grid-cols-2 gap-3">
                <Link to="/users" className="p-3 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-sm">
                  <div className="font-medium text-white">User &amp; Role Governance</div>
                  <div className="text-xs text-slate-400 mt-1">Manage accounts, unlock lockouts</div>
                </Link>
                <Link to="/backups" className="p-3 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-sm">
                  <div className="font-medium text-white">Backup &amp; Recovery</div>
                  <div className="text-xs text-slate-400 mt-1">Verify checksums, restore records</div>
                </Link>
                <Link to="/audit" className="p-3 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-sm">
                  <div className="font-medium text-white">Audit Integrity Check</div>
                  <div className="text-xs text-slate-400 mt-1">Verify SHA-256 hash chain</div>
                </Link>
                <Link to="/simulations" className="p-3 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-sm">
                  <div className="font-medium text-white">Threat Simulation Lab</div>
                  <div className="text-xs text-slate-400 mt-1">Run safe local attack demos</div>
                </Link>
              </div>
            </div>
          </div>
        </div>
      )}
    </Layout>
  );
}

export function DoctorDashboardPage() {
  const { user } = useAuth();
  const [patients, setPatients] = useState<PatientOut[]>([]);
  const [records, setRecords] = useState<RecordOut[]>([]);

  useEffect(() => {
    apiRequest<PatientOut[]>('/patients').then(setPatients).catch(() => {});
    apiRequest<RecordOut[]>('/records').then(setRecords).catch(() => {});
  }, []);

  return (
    <Layout title="Doctor Clinical Workspace">
      <div className="space-y-6">
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
          <StatCard label="Assigned Patients" value={patients.length} sub={`Dept: ${user?.department_name}`} icon={<Users className="w-4 h-4 text-sky-400" />} />
          <StatCard label="Accessible Clinical Records" value={records.length} sub="Least-privilege scoped" icon={<FileLock2 className="w-4 h-4 text-emerald-400" />} />
          <StatCard label="Access Protection" value="Verified" sub="IDOR & Audit Logging Active" icon={<ShieldCheck className="w-4 h-4 text-sky-400" />} />
        </div>

        <div className="rounded-xl bg-slate-900 border border-slate-800 p-5">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-white">Assigned Synthetic Patients</h2>
            <Link to="/records" className="text-xs text-sky-400 hover:underline">Open Medical Records</Link>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead className="text-xs uppercase text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2 pr-4">MRN</th>
                  <th className="py-2 pr-4">Patient Name</th>
                  <th className="py-2 pr-4">Department</th>
                  <th className="py-2 pr-4">Appointment</th>
                  <th className="py-2">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {patients.map((p) => (
                  <tr key={p.id}>
                    <td className="py-2.5 pr-4 font-mono text-xs text-sky-300">{p.mrn}</td>
                    <td className="py-2.5 pr-4 font-medium text-white">{p.full_name}</td>
                    <td className="py-2.5 pr-4 text-slate-300">{p.department_name}</td>
                    <td className="py-2.5 pr-4 text-slate-400 text-xs">{p.appointment_info || 'Scheduled'}</td>
                    <td className="py-2.5">
                      <Link to={`/patients/${p.id}`} className="text-xs text-sky-400 hover:underline">View Chart</Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </Layout>
  );
}

export function NurseDashboardPage() {
  const [patients, setPatients] = useState<PatientOut[]>([]);
  const [records, setRecords] = useState<RecordOut[]>([]);

  useEffect(() => {
    apiRequest<PatientOut[]>('/patients').then(setPatients).catch(() => {});
    apiRequest<RecordOut[]>('/records').then(setRecords).catch(() => {});
  }, []);

  return (
    <Layout title="Nurse Care & Treatment Workspace">
      <div className="space-y-6">
        <div className="p-3.5 rounded-xl bg-sky-500/10 border border-sky-500/30 text-xs text-sky-200">
          Least-Privilege Scope: You can view assigned patients and update treatment notes/observations. Core diagnosis,
          prescription edits, and administrative settings are restricted.
        </div>
        <div className="grid sm:grid-cols-2 gap-4">
          <StatCard label="Assigned Ward Patients" value={patients.length} icon={<UserCheck className="w-4 h-4 text-emerald-400" />} />
          <StatCard label="Active Treatment Plans" value={records.length} icon={<Activity className="w-4 h-4 text-sky-400" />} />
        </div>
        <div className="rounded-xl bg-slate-900 border border-slate-800 p-5">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-sm font-semibold text-white">Assigned Care Queue</h2>
            <Link to="/records" className="text-xs text-sky-400 hover:underline">Update Treatment Notes</Link>
          </div>
          <div className="space-y-2">
            {patients.map((p) => (
              <div key={p.id} className="p-3 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between">
                <div>
                  <div className="text-sm font-medium text-white">{p.full_name}</div>
                  <div className="text-xs text-slate-400">{p.mrn} • {p.department_name}</div>
                </div>
                <Link to={`/patients/${p.id}`} className="text-xs text-sky-400 hover:underline">Open Profile</Link>
              </div>
            ))}
          </div>
        </div>
      </div>
    </Layout>
  );
}

export function ReceptionistDashboardPage() {
  const [patients, setPatients] = useState<PatientOut[]>([]);

  useEffect(() => {
    apiRequest<PatientOut[]>('/patients').then(setPatients).catch(() => {});
  }, []);

  return (
    <Layout title="Receptionist Front-Desk Workspace">
      <div className="space-y-6">
        <div className="p-3.5 rounded-xl bg-amber-500/10 border border-amber-500/30 text-xs text-amber-200">
          Privacy Policy Enforced: Reception staff can register patients, update demographics, and schedule appointments.
          Confidential medical diagnoses and lab reports are blocked at the API layer.
        </div>
        <div className="grid sm:grid-cols-2 gap-4">
          <StatCard label="Total Registered Patients" value={patients.length} icon={<Users className="w-4 h-4 text-sky-400" />} />
          <StatCard label="Patient Registration" value="Open" sub="Synthetic demographic intake" icon={<UserCheck className="w-4 h-4 text-emerald-400" />} />
        </div>
        <div className="rounded-xl bg-slate-900 border border-slate-800 p-5">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-sm font-semibold text-white">Recent Patient Registrations &amp; Appointments</h2>
            <Link to="/patients" className="text-xs text-sky-400 hover:underline">Manage Directory</Link>
          </div>
          <div className="space-y-2">
            {patients.map((p) => (
              <div key={p.id} className="p-3 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between text-sm">
                <div>
                  <div className="font-medium text-white">{p.full_name}</div>
                  <div className="text-xs text-slate-400">{p.mrn} • {p.appointment_info || 'No appointment set'}</div>
                </div>
                <Link to={`/patients/${p.id}`} className="text-xs text-sky-400 hover:underline">Edit Demographics</Link>
              </div>
            ))}
          </div>
        </div>
      </div>
    </Layout>
  );
}
