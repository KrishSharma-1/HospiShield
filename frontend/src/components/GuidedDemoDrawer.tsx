import { useState } from 'react';
import { Link } from 'react-router-dom';
import { CheckCircle2, ChevronRight, Compass, X } from 'lucide-react';
import type { UserRole } from '../types/api';

const DEMO_STEPS: Array<{ id: number; title: string; detail: string; to: string; roles: UserRole[] }> = [
  {
    id: 1,
    title: '1. Inspect Role-Scoped Dashboard',
    detail: 'Review your active synthetic role, system health, and top risky users.',
    to: '/security/monitoring',
    roles: ['admin', 'security_officer'],
  },
  {
    id: 2,
    title: '2. Run Attack Simulation',
    detail: 'Open Simulation Lab and trigger a brute-force, bulk download, or ransomware simulation.',
    to: '/simulations',
    roles: ['admin', 'security_officer'],
  },
  {
    id: 3,
    title: '3. Triage Alert & False-Positive Feedback',
    detail: 'Inspect weighted risk factors, "Unusual for this user?", assign analyst, or tune thresholds.',
    to: '/security/alerts',
    roles: ['admin', 'security_officer'],
  },
  {
    id: 4,
    title: '4. Investigate Correlated Incident',
    detail: 'Review the multi-stage kill-chain timeline and move incident from open to resolved.',
    to: '/security/incidents',
    roles: ['admin', 'security_officer'],
  },
  {
    id: 5,
    title: '5. Verify Tamper-Evident Audit & Backup',
    detail: 'Verify HMAC-SHA256 audit hash chain and perform a non-destructive backup restore.',
    to: '/audit',
    roles: ['admin', 'security_officer'],
  },
];

export function GuidedDemoDrawer({ role, onClose }: { role: UserRole; onClose: () => void }) {
  const [completed, setCompleted] = useState<number[]>([]);
  const steps = DEMO_STEPS.filter((s) => s.roles.includes(role));

  const toggle = (id: number) =>
    setCompleted((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));

  return (
    <div className="mb-5 rounded-xl bg-gradient-to-r from-sky-950/70 via-slate-900 to-violet-950/60 border border-sky-500/30 p-4">
      <div className="flex items-center justify-between gap-2 mb-3">
        <div className="flex items-center gap-2 text-sm font-semibold text-sky-300">
          <Compass className="w-4 h-4" />
          <span>Guided Attack &amp; Triage Demo Walkthrough</span>
        </div>
        <button onClick={onClose} className="text-xs text-slate-400 hover:text-white inline-flex items-center gap-1">
          <X className="w-4 h-4" />
          Close
        </button>
      </div>
      {steps.length === 0 ? (
        <p className="text-xs text-slate-300">
          Clinical / Front-desk Demo Flow: Visit <strong>Patient Directory</strong> or <strong>Medical Records</strong> to
          test least-privilege scoping and Break-Glass Emergency Access (Admin / Security Officer accounts run the SOC
          Simulation &amp; Triage walkthrough).
        </p>
      ) : (
        <div className="grid sm:grid-cols-2 lg:grid-cols-5 gap-2.5">
          {steps.map((step) => {
            const done = completed.includes(step.id);
            return (
              <div
                key={step.id}
                className={`p-3 rounded-lg border text-xs flex flex-col justify-between gap-2 ${
                  done ? 'bg-emerald-950/40 border-emerald-500/40' : 'bg-slate-950/70 border-slate-800'
                }`}
              >
                <div>
                  <div className="font-semibold text-white">{step.title}</div>
                  <p className="text-slate-400 mt-1 leading-snug">{step.detail}</p>
                </div>
                <div className="flex items-center justify-between pt-1">
                  <button
                    type="button"
                    onClick={() => toggle(step.id)}
                    className={`inline-flex items-center gap-1 ${done ? 'text-emerald-300' : 'text-slate-400 hover:text-white'}`}
                  >
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    {done ? 'Done' : 'Mark'}
                  </button>
                  <Link to={step.to} className="inline-flex items-center gap-0.5 text-sky-400 hover:underline font-medium">
                    Go <ChevronRight className="w-3 h-3" />
                  </Link>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
