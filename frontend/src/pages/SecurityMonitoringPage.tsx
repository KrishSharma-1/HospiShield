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
import { Activity, AlertTriangle, CheckCircle2, Download, FileWarning, Lock } from 'lucide-react';
import { apiRequest } from '../api/client';
import { Layout } from '../components/Layout';
import { RiskBadge } from '../components/RiskBadge';
import type { DashboardResponse } from '../types/api';

export function SecurityMonitoringPage() {
  const [data, setData] = useState<DashboardResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    apiRequest<DashboardResponse>('/security/dashboard')
      .then(setData)
      .catch((e) => setError(e.message));
  }, []);

  return (
    <Layout title="Security Monitoring & Threat Telemetry">
      {error && <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-200 text-sm mb-4">{error}</div>}
      {data && (
        <div className="space-y-6">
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
                      {ev.is_simulated && (
                        <span className="px-2 py-0.5 rounded bg-violet-500/15 text-violet-300 text-[10px] border border-violet-500/30">
                          Simulated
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
