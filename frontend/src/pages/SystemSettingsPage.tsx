import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { QRCodeSVG } from 'qrcode.react';
import { KeyRound, Laptop, Lock, Shield, Sliders } from 'lucide-react';
import { apiRequest, ApiError } from '../api/client';
import { Layout } from '../components/Layout';
import { useAuth } from '../context/AuthContext';
import type { PolicyOut, SessionOut } from '../types/api';

const RULE_EXPLANATIONS: Record<string, string> = {
  max_failed_logins: 'Number of failed logins for a (username, IP) pair before triggering temporary exponential-backoff lockout.',
  lockout_minutes: 'Base lockout duration in minutes (doubles on repeated lockouts up to 24 hours).',
  bulk_download_threshold: 'Maximum document downloads/exports allowed in 10 minutes before flagging bulk exfiltration.',
  mass_record_view_threshold: 'Maximum patient record views allowed in 10 minutes before flagging mass chart browsing.',
  password_spray_user_threshold: 'Number of distinct usernames failing from one IP in 15m before flagging password spraying.',
  privileged_burst_threshold: 'Number of sensitive admin/policy/key actions in 5m before flagging a privileged burst.',
  ransomware_burst_threshold: 'Number of rapid file uploads/quarantines in 2m triggering ransomware heuristic.',
  dedup_cooldown_minutes: 'Window in minutes to merge identical (user, category) alerts rather than emitting duplicates.',
  weight_new_ip: 'Risk points added when a user authenticates or accesses records from an unseen IP/subnet.',
  weight_off_hours: 'Risk points added for clinical access outside scheduled shift hours without a roster exception.',
  weight_outside_assignment: 'Risk points added when staff attempt to access an unassigned or role-restricted patient.',
  weight_volume_zscore: 'Risk points added when access/download counts exceed threshold or baseline z-score.',
};

export function SystemSettingsPage() {
  const { user, refreshUser } = useAuth();
  const [policies, setPolicies] = useState<PolicyOut[]>([]);
  const [policyDrafts, setPolicyDrafts] = useState<Record<string, string>>({});
  const [sessions, setSessions] = useState<SessionOut[]>([]);
  const [mfaUri, setMfaUri] = useState<string | null>(null);
  const [mfaPreview, setMfaPreview] = useState<string | null>(null);
  const [otpCode, setOtpCode] = useState('');

  const [currPwd, setCurrPwd] = useState('');
  const [newPwd, setNewPwd] = useState('');

  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const isAdmin = user?.role === 'admin';
  const canViewPolicies = user?.role === 'admin' || user?.role === 'security_officer';

  const loadSessions = useCallback(async () => {
    try {
      const s = await apiRequest<SessionOut[]>('/auth/sessions');
      setSessions(s);
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    void loadSessions();
    if (!canViewPolicies) return;
    apiRequest<PolicyOut[]>('/policies')
      .then((rows) => {
        setPolicies(rows);
        const map: Record<string, string> = {};
        rows.forEach((r) => {
          map[r.key] = r.value;
        });
        setPolicyDrafts(map);
      })
      .catch(() => {});
  }, [canViewPolicies, loadSessions]);

  const savePolicy = async (key: string) => {
    setError(null);
    setMessage(null);
    try {
      const updated = await apiRequest<PolicyOut>(`/policies/${key}`, {
        method: 'PATCH',
        body: JSON.stringify({ value: policyDrafts[key] }),
      });
      setPolicies((prev) => prev.map((p) => (p.key === key ? updated : p)));
      setMessage(`Policy '${key}' updated.`);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to update policy.');
    }
  };

  const initMfa = async () => {
    setError(null);
    try {
      const res = await apiRequest<{ provisioning_uri: string; secret_preview: string }>('/auth/mfa/setup', {
        method: 'POST',
      });
      setMfaUri(res.provisioning_uri);
      setMfaPreview(res.secret_preview);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to initialize MFA.');
    }
  };

  const confirmMfa = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await apiRequest('/auth/mfa/enable', {
        method: 'POST',
        body: JSON.stringify({ code: otpCode }),
      });
      setMessage('TOTP Multi-Factor Authentication enabled on your account.');
      setMfaUri(null);
      setOtpCode('');
      await refreshUser();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Invalid OTP code.');
    }
  };

  const handleChangePassword = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setMessage(null);
    try {
      const res = await apiRequest<{ message: string }>('/auth/change-password', {
        method: 'POST',
        body: JSON.stringify({ current_password: currPwd, new_password: newPwd }),
      });
      setCurrPwd('');
      setNewPwd('');
      setMessage(res.message);
      await loadSessions();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Password update failed.');
    }
  };

  const revokeSession = async (id: number) => {
    setError(null);
    try {
      await apiRequest(`/auth/sessions/${id}`, { method: 'DELETE' });
      setMessage('Session revoked.');
      await loadSessions();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to revoke session.');
    }
  };

  return (
    <Layout title="Account Security, Active Sessions & Policy Tuning">
      <div className="space-y-6">
        {error && <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-200 text-sm">{error}</div>}
        {message && <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-200 text-sm">{message}</div>}

        <div className="grid lg:grid-cols-2 gap-6">
          {/* Account MFA Enrollment with QR Code */}
          <div className="rounded-xl bg-slate-900 border border-slate-800 p-5 space-y-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <KeyRound className="w-4 h-4 text-sky-400" />
                <h2 className="text-sm font-semibold text-white">Multi-Factor Authentication (TOTP QR)</h2>
              </div>
              <span className={`text-xs font-medium ${user?.mfa_enabled ? 'text-emerald-400' : 'text-amber-300'}`}>
                {user?.mfa_enabled ? 'Enabled' : 'Not Enabled'}
              </span>
            </div>
            {!user?.mfa_enabled && !mfaUri && (
              <button onClick={() => void initMfa()} className="px-4 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold">
                Generate TOTP QR Code
              </button>
            )}
            {mfaUri && (
              <form onSubmit={confirmMfa} className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-3 text-xs">
                <div className="flex flex-col sm:flex-row gap-4 items-center">
                  <div className="p-2 bg-white rounded-lg shrink-0">
                    <QRCodeSVG value={mfaUri} size={128} />
                  </div>
                  <div className="space-y-1.5 min-w-0">
                    <div className="text-slate-300">
                      Scan with Google Authenticator / Authy (Secret preview: <span className="font-mono text-sky-300">{mfaPreview}</span>)
                    </div>
                    <div className="p-2 rounded bg-slate-900 font-mono text-[10px] break-all text-slate-300">{mfaUri}</div>
                  </div>
                </div>
                <div className="flex gap-2 max-w-xs">
                  <input
                    required
                    maxLength={6}
                    pattern="\d{6}"
                    value={otpCode}
                    onChange={(e) => setOtpCode(e.target.value)}
                    placeholder="Enter 6-digit OTP"
                    className="flex-1 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-white font-mono"
                  />
                  <button type="submit" className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white font-semibold">
                    Verify &amp; Enable
                  </button>
                </div>
              </form>
            )}
          </div>

          {/* Self-Service Password Change */}
          <div className="rounded-xl bg-slate-900 border border-slate-800 p-5 space-y-4">
            <div className="flex items-center gap-2">
              <Lock className="w-4 h-4 text-sky-400" />
              <h2 className="text-sm font-semibold text-white">Self-Service Password Update</h2>
            </div>
            <form onSubmit={handleChangePassword} className="space-y-3">
              <div>
                <label htmlFor="curr-pwd" className="block text-xs text-slate-400 mb-1">Current Password</label>
                <input id="curr-pwd" type="password" required value={currPwd} onChange={(e) => setCurrPwd(e.target.value)} className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white" />
              </div>
              <div>
                <label htmlFor="new-pwd" className="block text-xs text-slate-400 mb-1">New Password (min 8 chars)</label>
                <input id="new-pwd" type="password" required minLength={8} value={newPwd} onChange={(e) => setNewPwd(e.target.value)} className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white" />
              </div>
              <button type="submit" className="px-4 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold">
                Update Password
              </button>
            </form>
          </div>
        </div>

        {/* Active Sessions Management */}
        <div className="rounded-xl bg-slate-900 border border-slate-800 p-5 space-y-3">
          <div className="flex items-center gap-2">
            <Laptop className="w-4 h-4 text-emerald-400" />
            <h2 className="text-sm font-semibold text-white">My Active Sessions ({sessions.length})</h2>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="uppercase text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2 pr-4">IP Address</th>
                  <th className="py-2 pr-4">Client / User-Agent</th>
                  <th className="py-2 pr-4">Created</th>
                  <th className="py-2 pr-4">Expires</th>
                  <th className="py-2">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800">
                {sessions.map((s) => (
                  <tr key={s.id}>
                    <td className="py-2 pr-4 font-mono text-sky-300">
                      {s.ip_address} {s.is_current && <span className="ml-1 text-emerald-400">(Current)</span>}
                    </td>
                    <td className="py-2 pr-4 text-slate-300 truncate max-w-xs">{s.user_agent}</td>
                    <td className="py-2 pr-4 text-slate-400">{new Date(s.created_at).toLocaleString()}</td>
                    <td className="py-2 pr-4 text-slate-400">{new Date(s.expires_at).toLocaleString()}</td>
                    <td className="py-2">
                      <button onClick={() => void revokeSession(s.id)} className="text-rose-400 hover:underline">
                        Revoke
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Admin Rules & Policy Tuning */}
        {canViewPolicies && (
          <div className="rounded-xl bg-slate-900 border border-slate-800 p-5 space-y-4">
            <div className="flex items-center gap-2">
              <Sliders className="w-4 h-4 text-sky-400" />
              <h2 className="text-sm font-semibold text-white">Detection Rules &amp; Policy Tuning</h2>
            </div>
            <div className="space-y-3">
              {policies.map((p) => (
                <div key={p.key} className="p-3 rounded-lg bg-slate-950 border border-slate-800 flex flex-wrap items-center justify-between gap-3">
                  <div className="max-w-2xl">
                    <div className="font-mono text-xs text-sky-300">{p.key}</div>
                    <div className="text-xs text-slate-200 mt-0.5">{RULE_EXPLANATIONS[p.key] || p.description}</div>
                  </div>
                  <div className="flex items-center gap-2">
                    <input
                      aria-label={`Policy value for ${p.key}`}
                      disabled={!isAdmin}
                      value={policyDrafts[p.key] ?? p.value}
                      onChange={(e) => setPolicyDrafts((prev) => ({ ...prev, [p.key]: e.target.value }))}
                      className="w-28 px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-xs text-white disabled:opacity-60"
                    />
                    {isAdmin && (
                      <button onClick={() => void savePolicy(p.key)} className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-white">
                        Save
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </div>
        )}

        <div className="rounded-xl bg-slate-900 border border-slate-800 p-5 space-y-2 text-xs text-slate-300">
          <div className="flex items-center gap-2 text-white font-semibold text-sm">
            <Shield className="w-4 h-4 text-emerald-400" />
            <span>Privacy, DPDP Act 2023 Awareness &amp; Prototype Limitations</span>
          </div>
          <p>
            HospitalShield uses synthetic patient records only, enforces Argon2id password hashing, versioned HKDF
            AES-256-GCM field &amp; file encryption at rest, parameterized SQLAlchemy queries, and backend RBAC/ABAC.
          </p>
          <p className="text-amber-300">
            Disclaimer: This academic prototype (VTU 1BCP308) is not certified, production-hardened, or automatically
            compliant with India&apos;s Digital Personal Data Protection Act, 2023 or clinical regulations.
          </p>
        </div>
      </div>
    </Layout>
  );
}
