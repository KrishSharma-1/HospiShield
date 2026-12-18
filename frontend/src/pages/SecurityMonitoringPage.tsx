import { useEffect, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Activity, AlertTriangle, CheckCircle2, Download, FileWarning, Lock, ShieldCheck, Users } from 'lucide-react';
import { apiRequest } from '../api/client';
import { Layout } from '../components/Layout';
import { RiskBadge } from '../components/RiskBadge';
import type { DashboardResponse } from '../types/api';

export function SecurityMonitoringPage() {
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
    <Layout title="Security Monitoring & Threat Telemetry">
      {loading && <div className="p-8 text-center text-sm text-slate-400">Loading security telemetry...</div>}
      {error && <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-200 text-sm mb-4">{error}</div>}
      {data && (
        <div className="space-y-6">
          {/* System Health & Audit-Chain Status */}
          <div className="rounded-xl bg-slate-900 border border-slate-800 p-4 flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-3 text-xs">
              <span className="font-semibold text-white">System Health:</span>
              <span className="px-2.5 py-1 rounded-full bg-emerald-500/10 text-emerald-300 border border-emerald-500/20">
                DB: {data.system_health?.database || 'ok'}
              </span>
              <span className="px-2.5 py-1 rounded-full bg-sky-500/10 text-sky-300 border border-sky-500/20">
                Rate Limiter: {data.system_health?.rate_limiter || 'in_memory'}
              </span>
              <span className="px-2.5 py-1 rounded-full bg-slate-800 text-slate-200 border border-slate-700">
                Backup: {data.latest_backup_status}
              </span>
            </div>
            <div
              className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold border ${
                data.audit_chain_valid
                  ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                  : 'bg-rose-500/15 text-rose-300 border-rose-500/30'
              }`}
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              Audit Chain: {data.audit_chain_valid ? 'Verified Intact' : 'Tamper Alert'}
            </div>
          </div>

          <div className="grid grid-cols-2 lg:grid-cols-5 gap-4">
            <div className="rounded-xl bg-slate-900 border border-slate-800 p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Successful Logins</span>
                <CheckCircle2 className="w-4 h-4 text-emerald-400" />
              </div>
              <div className="mt-2 text-2xl font-bold text-white">{data.successful_logins}</div>
            </div>
            <div className="rounded-xl bg-slate-900 border border-slate-800 p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Failed Logins</span>
                <Lock className="w-4 h-4 text-amber-400" />
              </div>
              <div className="mt-2 text-2xl font-bold text-white">{data.failed_logins}</div>
            </div>
            <div className="rounded-xl bg-slate-900 border border-slate-800 p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Suspicious Events</span>
                <Activity className="w-4 h-4 text-sky-400" />
              </div>
              <div className="mt-2 text-2xl font-bold text-white">{data.suspicious_events}</div>
            </div>
            <div className="rounded-xl bg-slate-900 border border-slate-800 p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Unusual Downloads</span>
                <Download className="w-4 h-4 text-orange-400" />
              </div>
              <div className="mt-2 text-2xl font-bold text-white">{data.unusual_downloads}</div>
            </div>
            <div className="rounded-xl bg-slate-900 border border-slate-800 p-4">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>File / Ransom Alerts</span>
                <FileWarning className="w-4 h-4 text-rose-400" />
              </div>
              <div className="mt-2 text-2xl font-bold text-white">{data.file_modification_events}</div>
            </div>
          </div>

          <div className="grid lg:grid-cols-2 gap-6">
            <div className="rounded-xl bg-slate-900 border border-slate-800 p-5">
              <h2 className="text-sm font-semibold text-white mb-4">Authentication &amp; Event Activity (Last 6 Hours)</h2>
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <LineChart data={data.trends}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="label" stroke="#94a3b8" fontSize={12} />
                    <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                    <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', color: '#f8fafc' }} />
                    <Legend />
                    <Line type="monotone" dataKey="successful_logins" name="Successful Logins" stroke="#34d399" strokeWidth={2} />
                    <Line type="monotone" dataKey="failed_logins" name="Failed Logins" stroke="#fbbf24" strokeWidth={2} />
                    <Line type="monotone" dataKey="security_events" name="Threat Detections" stroke="#f43f5e" strokeWidth={2} />
                  </LineChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="rounded-xl bg-slate-900 border border-slate-800 p-5">
              <h2 className="text-sm font-semibold text-white mb-4">Security Events by Risk Severity</h2>
              <div className="h-64">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={data.risk_breakdown}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis dataKey="risk_level" stroke="#94a3b8" fontSize={12} />
                    <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                    <Tooltip contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', color: '#f8fafc' }} />
                    <Bar dataKey="count" name="Events" fill="#38bdf8" radius={[6, 6, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Top Risky Users */}
          <div className="rounded-xl bg-slate-900 border border-slate-800 p-5">
            <div className="flex items-center gap-2 mb-3">
              <Users className="w-4 h-4 text-rose-400" />
              <h2 className="text-sm font-semibold text-white">Top Risky Users (Cumulative Weighted Score)</h2>
            </div>
            {(!data.top_risky_users || data.top_risky_users.length === 0) ? (
              <p className="text-xs text-slate-400">No elevated user risk scores recorded yet.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-xs text-left">
                  <thead className="uppercase text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="py-2 pr-4">Staff Member</th>
                      <th className="py-2 pr-4">Role</th>
                      <th className="py-2 pr-4">Events</th>
                      <th className="py-2">Cumulative Risk Score</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800">
                    {data.top_risky_users.map((u) => (
                      <tr key={u.user_id}>
                        <td className="py-2 pr-4 text-white font-medium">{u.full_name} ({u.username})</td>
                        <td className="py-2 pr-4 text-sky-300 uppercase">{u.role.replace('_', ' ')}</td>
                        <td className="py-2 pr-4 text-slate-300">{u.event_count}</td>
                        <td className="py-2 font-mono font-semibold text-rose-300">{u.total_risk_score}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          <div className="rounded-xl bg-slate-900 border border-slate-800 p-5">
            <div className="flex items-center gap-2 mb-3">
              <AlertTriangle className="w-4 h-4 text-amber-400" />
              <h2 className="text-sm font-semibold text-white">Latest Detected Security Events</h2>
            </div>
            <div className="space-y-2">
              {data.recent_events.length === 0 && (
                <p className="text-xs text-slate-400">No security events detected yet. Run a scenario in the Simulation Lab to test live detections.</p>
              )}
              {data.recent_events.map((ev) => (
                <div key={ev.id} className="p-3 rounded-lg bg-slate-950 border border-slate-800 flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <div className="flex items-center gap-2">
                      <RiskBadge level={ev.risk_level} />
                      <span className="text-xs font-mono text-slate-400">{ev.event_uid}</span>
                      <span className="text-xs font-semibold text-white">{ev.category.replace(/_/g, ' ')}</span>
                      {(ev.occurrence_count || 1) > 1 && (
                        <span className="px-1.5 py-0.5 rounded bg-slate-800 text-[10px] text-slate-300">
                          x{ev.occurrence_count}
                        </span>
                      )}
                    </div>
                    <p className="text-xs text-slate-300 mt-1">{ev.detection_reason}</p>
                  </div>
                  <div className="text-xs text-slate-400 text-right">
                    <div>Score: {ev.risk_score}/100</div>
                    <div>{new Date(ev.detected_at).toLocaleString()}</div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </Layout>
  );
}
