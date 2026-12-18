import { useEffect, useState, type FormEvent } from 'react';
import { KeyRound, Shield, Sliders } from 'lucide-react';
import { apiRequest, ApiError } from '../api/client';
import { Layout } from '../components/Layout';
import { useAuth } from '../context/AuthContext';
import type { PolicyOut } from '../types/api';

export function SystemSettingsPage() {
  const { user, refreshUser } = useAuth();
  const [policies, setPolicies] = useState<PolicyOut[]>([]);
  const [policyDrafts, setPolicyDrafts] = useState<Record<string, string>>({});
  const [mfaUri, setMfaUri] = useState<string | null>(null);
  const [mfaPreview, setMfaPreview] = useState<string | null>(null);
  const [otpCode, setOtpCode] = useState('');
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const isAdmin = user?.role === 'admin';
  const canViewPolicies = user?.role === 'admin' || user?.role === 'security_officer';

  useEffect(() => {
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
  }, [canViewPolicies]);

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

  return (
    <Layout title="System Security Settings & Privacy Governance">
      <div className="space-y-6">
        {error && <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-200 text-sm">{error}</div>}
        {message && <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-200 text-sm">{message}</div>}

        {/* Account MFA Enrollment */}
        <div className="rounded-xl bg-slate-900 border border-slate-800 p-5 space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-sky-400" />
              <h2 className="text-sm font-semibold text-white">Multi-Factor Authentication (TOTP)</h2>
            </div>
            <span className={`text-xs font-medium ${user?.mfa_enabled ? 'text-emerald-400' : 'text-amber-300'}`}>
              {user?.mfa_enabled ? 'Enabled' : 'Not Enabled'}
            </span>
          </div>
          {!user?.mfa_enabled && !mfaUri && (
            <button onClick={() => void initMfa()} className="px-4 py-2 rounded-xl bg-sky-600 hover:bg-sky-500 text-white text-xs font-semibold">
              Configure TOTP Authenticator
            </button>
          )}
          {mfaUri && (
            <form onSubmit={confirmMfa} className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-3 text-xs">
              <div className="text-slate-300">
                Add this provisioning URI to your authenticator app (Secret preview: <span className="font-mono text-sky-300">{mfaPreview}</span>):
              </div>
              <div className="p-2 rounded bg-slate-900 font-mono text-[11px] break-all text-slate-200">{mfaUri}</div>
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

        {/* Configurable Security Policies */}
        {canViewPolicies && (
          <div className="rounded-xl bg-slate-900 border border-slate-800 p-5 space-y-4">
            <div className="flex items-center gap-2">
              <Sliders className="w-4 h-4 text-sky-400" />
              <h2 className="text-sm font-semibold text-white">Detection &amp; Lockout Threshold Policies</h2>
            </div>
            <div className="space-y-3">
              {policies.map((p) => (
                <div key={p.key} className="p-3 rounded-lg bg-slate-950 border border-slate-800 flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <div className="font-mono text-xs text-sky-300">{p.key}</div>
                    <div className="text-xs text-slate-400">{p.description}</div>
                  </div>
                  <div className="flex items-center gap-2">
                    <input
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

        {/* Privacy & Limitations Notice */}
        <div className="rounded-xl bg-slate-900 border border-slate-800 p-5 space-y-2 text-xs text-slate-300">
          <div className="flex items-center gap-2 text-white font-semibold text-sm">
            <Shield className="w-4 h-4 text-emerald-400" />
            <span>Privacy, DPDP Act 2023 Awareness &amp; Prototype Limitations</span>
          </div>
          <p>
            HospitalShield uses synthetic patient records only, enforces Argon2id password hashing, AES-256-GCM
            encryption at rest for documents/backups, parameterized SQLAlchemy queries, and backend RBAC/ABAC.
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
