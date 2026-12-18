import { useEffect, useState } from 'react';
import { FlaskConical, Play } from 'lucide-react';
import { apiRequest, ApiError } from '../api/client';
import { Layout } from '../components/Layout';
import { RiskBadge } from '../components/RiskBadge';
import type { SimulationRunResponse, SimulationScenarioOut } from '../types/api';

export function SimulationLabPage() {
  const [scenarios, setScenarios] = useState<SimulationScenarioOut[]>([]);
  const [lastResult, setLastResult] = useState<SimulationRunResponse | null>(null);
  const [runningId, setRunningId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    apiRequest<SimulationScenarioOut[]>('/simulations/scenarios')
      .then(setScenarios)
      .catch((e) => setError(e.message));
  }, []);

  const runScenario = async (id: string) => {
    setRunningId(id);
    setError(null);
    try {
      const res = await apiRequest<SimulationRunResponse>(`/simulations/run/${id}`, { method: 'POST' });
      setLastResult(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Simulation failed.');
    } finally {
      setRunningId(null);
    }
  };

  return (
    <Layout title="Controlled Security Simulation Lab">
      <div className="space-y-6">
        <div className="p-4 rounded-xl bg-violet-500/10 border border-violet-500/30 text-xs text-violet-200">
          <strong>Controlled Local Lab Only:</strong> All simulations run exclusively against local synthetic data and
          synthetic accounts. Simulated events are tagged <code className="font-mono">is_simulated=true</code> in
          Security Monitoring and Threat Alerts.
        </div>

        {error && <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-200 text-sm">{error}</div>}

        <div className="grid md:grid-cols-2 gap-4">
          {scenarios.map((sc) => (
            <div key={sc.id} className="rounded-xl bg-slate-900 border border-slate-800 p-5 flex flex-col justify-between gap-4">
              <div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-sky-400">{sc.threat_category}</span>
                  <span className="text-[11px] px-2 py-0.5 rounded bg-slate-800 text-slate-300">Expected: {sc.expected_risk}</span>
                </div>
                <h3 className="mt-1.5 text-sm font-semibold text-white flex items-center gap-2">
                  <FlaskConical className="w-4 h-4 text-violet-400" />
                  {sc.title}
                </h3>
                <p className="mt-1.5 text-xs text-slate-300 leading-relaxed">{sc.description}</p>
              </div>
              <button
                onClick={() => void runScenario(sc.id)}
                disabled={runningId === sc.id}
                className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded-xl bg-violet-600 hover:bg-violet-500 disabled:opacity-50 text-white text-xs font-semibold"
              >
                <Play className="w-3.5 h-3.5" />
                {runningId === sc.id ? 'Running Simulation...' : 'Run Safe Simulation'}
              </button>
            </div>
          ))}
        </div>

        {lastResult && (
          <div className="rounded-xl bg-slate-900 border border-emerald-500/40 p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-white">
                Simulation Result: {lastResult.title}
              </h2>
              <span className="text-xs font-mono text-emerald-300">
                Detected: {lastResult.detected ? 'YES' : 'NO'} • Latency: {lastResult.latency_ms} ms
              </span>
            </div>
            <div className="space-y-2">
              {lastResult.events_generated.map((ev) => (
                <div key={ev.id} className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-xs space-y-1">
                  <div className="flex items-center gap-2">
                    <RiskBadge level={ev.risk_level} />
                    <span className="font-mono text-slate-400">{ev.event_uid}</span>
                    <span className="font-semibold text-white">{ev.category}</span>
                  </div>
                  <p className="text-slate-300">{ev.detection_reason}</p>
                  <p className="text-sky-300"><strong>Recommended Action:</strong> {ev.recommended_response}</p>
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </Layout>
  );
}
