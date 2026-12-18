import { useState, type FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import { AlertCircle, KeyRound, Lock, ShieldCheck } from 'lucide-react';
import { ApiError, apiRequest } from '../api/client';
import { getDefaultRouteForRole, useAuth } from '../context/AuthContext';

const SYNTHETIC_DEMO_ACCOUNTS = [
  { label: 'Hospital Admin', username: 'admin_ananya', pwd: 'Admin@Shield2026!' },
  { label: 'Doctor (Cardiology)', username: 'dr_vikram', pwd: 'Doctor@Shield2026!' },
  { label: 'Nurse (Cardiology)', username: 'nurse_priya', pwd: 'Nurse@Shield2026!' },
  { label: 'Receptionist', username: 'recept_rahul', pwd: 'Recept@Shield2026!' },
  { label: 'Security Officer', username: 'sec_karthik', pwd: 'SecOps@Shield2026!' },
];

export function LoginPage() {
  const { login, verifyMfa } = useAuth();
  const navigate = useNavigate();

  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [mfaChallengeToken, setMfaChallengeToken] = useState<string | null>(null);
  const [otpCode, setOtpCode] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const [resetMode, setResetMode] = useState<'none' | 'request' | 'confirm'>('none');
  const [resetIdent, setResetIdent] = useState('');
  const [resetToken, setResetToken] = useState('');
  const [resetNewPwd, setResetNewPwd] = useState('');

  const handleLogin = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setInfo(null);
    setSubmitting(true);
    try {
      const res = await login(username.trim(), password);
      if (res.mfa_required && res.mfa_challenge_token) {
        setMfaChallengeToken(res.mfa_challenge_token);
      } else if (res.user) {
        navigate(getDefaultRouteForRole(res.user.role));
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to sign in. Verify backend availability.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleMfa = async (e: FormEvent) => {
    e.preventDefault();
    if (!mfaChallengeToken) return;
    setError(null);
    setSubmitting(true);
    try {
      const res = await verifyMfa(mfaChallengeToken, otpCode.trim());
      if (res.user) {
        navigate(getDefaultRouteForRole(res.user.role));
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Invalid MFA code.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleResetRequest = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setInfo(null);
    try {
      const res = await apiRequest<{ message: string; dev_reset_token?: string | null }>(
        '/auth/password-reset/request',
        { method: 'POST', body: JSON.stringify({ username_or_email: resetIdent }) }
      );
      setInfo(res.message);
      if (res.dev_reset_token) {
        setResetToken(res.dev_reset_token);
      }
      setResetMode('confirm');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Unable to request password reset.');
    }
  };

  const handleResetConfirm = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setInfo(null);
    try {
      const res = await apiRequest<{ message: string }>('/auth/password-reset/confirm', {
        method: 'POST',
        body: JSON.stringify({ token: resetToken, new_password: resetNewPwd }),
      });
      setInfo(res.message);
      setResetMode('none');
      setResetToken('');
      setResetNewPwd('');
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Password reset failed.');
    }
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 flex items-center justify-center p-4">
      <div className="max-w-4xl w-full grid md:grid-cols-2 gap-6 items-stretch">
        <div className="rounded-2xl bg-gradient-to-br from-slate-900 via-slate-900 to-sky-950/60 border border-slate-800 p-6 lg:p-8 flex flex-col justify-between">
          <div>
            <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-sky-500/15 border border-sky-500/30 text-sky-300 text-xs font-medium">
              <ShieldCheck className="w-4 h-4" />
              VTU 1BCP308 Defensive Security Prototype
            </div>
            <h1 className="mt-4 text-3xl font-bold text-white tracking-tight">HospitalShield</h1>
            <p className="mt-2 text-sm text-slate-300 leading-relaxed">
              Intelligent Hospital Records Protection, Role-Based Access Control, Tamper-Evident Audit Logging,
              and Threat Detection Platform.
            </p>
            <div className="mt-6 p-3.5 rounded-xl bg-slate-950/70 border border-slate-800 text-xs text-slate-300 space-y-1.5">
              <div className="font-semibold text-sky-300">Security Awareness Notice</div>
              <p>
                Verify the URL before entering staff credentials. Never share OTP codes or passwords. All patient
                records in this prototype are 100% synthetic.
              </p>
            </div>
          </div>

          <div className="mt-6">
            <div className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
              Synthetic Prototype Demo Accounts
            </div>
            <div className="grid grid-cols-1 gap-1.5">
              {SYNTHETIC_DEMO_ACCOUNTS.map((acc) => (
                <button
                  key={acc.username}
                  type="button"
                  onClick={() => {
                    setUsername(acc.username);
                    setPassword(acc.pwd);
                    setMfaChallengeToken(null);
                    setResetMode('none');
                    setError(null);
                  }}
                  className="text-left px-3 py-2 rounded-lg bg-slate-900/90 hover:bg-slate-800 border border-slate-800 text-xs flex items-center justify-between transition-colors"
                >
                  <span className="font-medium text-slate-200">{acc.label}</span>
                  <span className="font-mono text-sky-400">{acc.username}</span>
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="rounded-2xl bg-slate-900 border border-slate-800 p-6 lg:p-8 flex flex-col justify-center">
          <div className="flex items-center gap-2 text-sky-400 text-sm font-semibold">
            <Lock className="w-4 h-4" />
            <span>
              {resetMode !== 'none'
                ? 'Self-Service Password Reset'
                : mfaChallengeToken
                  ? 'Two-Factor Authentication'
                  : 'Staff Portal Sign-In'}
            </span>
          </div>
          <h2 className="mt-1 text-2xl font-bold text-white">
            {resetMode !== 'none'
              ? 'Recover Account Access'
              : mfaChallengeToken
                ? 'Enter 6-Digit Authenticator Code'
                : 'Authenticate Session'}
          </h2>

          {error && (
            <div role="alert" className="mt-4 p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-200 text-sm flex items-start gap-2">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
              <span>{error}</span>
            </div>
          )}
          {info && (
            <div className="mt-4 p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-200 text-sm">
              {info}
            </div>
          )}

          {resetMode === 'request' && (
            <form onSubmit={handleResetRequest} className="mt-6 space-y-4">
              <div>
                <label htmlFor="reset-ident" className="block text-xs font-medium text-slate-300 mb-1.5">
                  Username or Email
                </label>
                <input
                  id="reset-ident"
                  type="text"
                  required
                  value={resetIdent}
                  onChange={(e) => setResetIdent(e.target.value)}
                  className="w-full px-3.5 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-white text-sm"
                />
              </div>
              <button type="submit" className="w-full py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 text-white font-semibold text-sm">
                Request Reset Token
              </button>
              <button type="button" onClick={() => setResetMode('none')} className="w-full text-xs text-slate-400 hover:text-white">
                Back to Sign-In
              </button>
            </form>
          )}

          {resetMode === 'confirm' && (
            <form onSubmit={handleResetConfirm} className="mt-6 space-y-4">
              <div>
                <label htmlFor="reset-token" className="block text-xs font-medium text-slate-300 mb-1.5">
                  Reset Token
                </label>
                <input
                  id="reset-token"
                  type="text"
                  required
                  value={resetToken}
                  onChange={(e) => setResetToken(e.target.value)}
                  className="w-full px-3.5 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-white font-mono text-xs"
                />
              </div>
              <div>
                <label htmlFor="reset-new-pwd" className="block text-xs font-medium text-slate-300 mb-1.5">
                  New Password (min 8 chars)
                </label>
                <input
                  id="reset-new-pwd"
                  type="password"
                  required
                  minLength={8}
                  value={resetNewPwd}
                  onChange={(e) => setResetNewPwd(e.target.value)}
                  className="w-full px-3.5 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-white text-sm"
                />
              </div>
              <button type="submit" className="w-full py-2.5 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white font-semibold text-sm">
                Confirm New Password
              </button>
              <button type="button" onClick={() => setResetMode('none')} className="w-full text-xs text-slate-400 hover:text-white">
                Cancel
              </button>
            </form>
          )}

          {resetMode === 'none' && !mfaChallengeToken && (
            <form onSubmit={handleLogin} className="mt-6 space-y-4">
              <div>
                <label htmlFor="username" className="block text-xs font-medium text-slate-300 mb-1.5">
                  Staff Username
                </label>
                <input
                  id="username"
                  type="text"
                  required
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="e.g. admin_ananya"
                  className="w-full px-3.5 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-white text-sm focus:outline-none focus:border-sky-500"
                />
              </div>
              <div>
                <label htmlFor="password" className="block text-xs font-medium text-slate-300 mb-1.5">
                  Password
                </label>
                <input
                  id="password"
                  type="password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••••••"
                  className="w-full px-3.5 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-white text-sm focus:outline-none focus:border-sky-500"
                />
              </div>
              <button
                type="submit"
                disabled={submitting}
                className="w-full py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white font-semibold text-sm transition-colors"
              >
                {submitting ? 'Authenticating...' : 'Sign In Securely'}
              </button>
              <div className="text-right">
                <button
                  type="button"
                  onClick={() => {
                    setResetMode('request');
                    setError(null);
                    setInfo(null);
                  }}
                  className="text-xs text-sky-400 hover:underline"
                >
                  Forgot password?
                </button>
              </div>
            </form>
          )}

          {resetMode === 'none' && mfaChallengeToken && (
            <form onSubmit={handleMfa} className="mt-6 space-y-4">
              <div>
                <label htmlFor="otp" className="block text-xs font-medium text-slate-300 mb-1.5">
                  TOTP Code
                </label>
                <div className="relative">
                  <KeyRound className="w-4 h-4 text-slate-400 absolute left-3 top-3" />
                  <input
                    id="otp"
                    type="text"
                    required
                    maxLength={6}
                    pattern="\d{6}"
                    value={otpCode}
                    onChange={(e) => setOtpCode(e.target.value)}
                    placeholder="123456"
                    className="w-full pl-9 pr-3.5 py-2.5 rounded-xl bg-slate-950 border border-slate-700 text-white font-mono tracking-widest text-sm focus:outline-none focus:border-sky-500"
                  />
                </div>
              </div>
              <button
                type="submit"
                disabled={submitting}
                className="w-full py-2.5 rounded-xl bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white font-semibold text-sm"
              >
                {submitting ? 'Verifying...' : 'Verify OTP'}
              </button>
              <button
                type="button"
                onClick={() => {
                  setMfaChallengeToken(null);
                  setOtpCode('');
                }}
                className="w-full py-2 text-xs text-slate-400 hover:text-white"
              >
                Back to Password Sign-In
              </button>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}
