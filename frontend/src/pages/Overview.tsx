/**
 * Overview page.
 *
 * Stage 1 has no scan data, so this page reports what the build can actually do
 * rather than rendering zeroed dashboard tiles. Empty metric cards would imply a
 * clean cryptographic estate; stating "not yet implemented" is the honest
 * presentation, and the metric tiles arrive with the scanners in Stage 2.
 */
import { useQuery } from '@tanstack/react-query';
import { api } from '@/services/api';

export function Overview() {
  const { data: caps } = useQuery({
    queryKey: ['capabilities'],
    queryFn: api.capabilities,
  });
  const { data: kb } = useQuery({
    queryKey: ['kbVersion'],
    queryFn: api.knowledgeVersion,
  });

  return (
    <div className="space-y-6">
      <header>
        <h2 className="text-xl font-semibold text-slate-100">Overview</h2>
        <p className="mt-1 text-sm text-slate-400">
          Cryptographic posture and post-quantum readiness.
        </p>
      </header>

      <section className="panel p-4">
        <h3 className="text-sm font-medium text-slate-300">Knowledge base</h3>
        {kb ? (
          <dl className="mt-3 grid grid-cols-2 gap-3 text-sm sm:grid-cols-4">
            <div>
              <dt className="text-xs text-slate-500">Version</dt>
              <dd className="font-mono text-slate-200">{kb.knowledge_base_version}</dd>
            </div>
            <div>
              <dt className="text-xs text-slate-500">Risk model</dt>
              <dd className="font-mono text-slate-200">{kb.risk_model_version}</dd>
            </div>
            <div>
              <dt className="text-xs text-slate-500">Algorithms</dt>
              <dd className="font-mono text-slate-200">{kb.contents.algorithms}</dd>
            </div>
            <div>
              <dt className="text-xs text-slate-500">PQC mappings</dt>
              <dd className="font-mono text-slate-200">{kb.contents.migrations}</dd>
            </div>
          </dl>
        ) : (
          <p className="mt-2 text-sm text-slate-500">Loading…</p>
        )}
      </section>

      <section className="panel p-4">
        <h3 className="text-sm font-medium text-slate-300">Build status</h3>
        <p className="mt-1 text-xs text-slate-500">{caps?.stage}</p>
        {caps && (
          <ul className="mt-3 grid grid-cols-1 gap-1.5 text-sm sm:grid-cols-2">
            {Object.entries(caps.implemented).map(([feature, done]) => (
              <li key={feature} className="flex items-center gap-2">
                <span className={done ? 'text-emerald-400' : 'text-slate-600'}>
                  {done ? '●' : '○'}
                </span>
                <span className={done ? 'text-slate-300' : 'text-slate-500'}>
                  {feature.replace(/_/g, ' ')}
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>

      {caps && (
        <section className="panel p-4">
          <h3 className="text-sm font-medium text-slate-300">Simulated in this phase</h3>
          <p className="mt-1 text-xs text-slate-500">
            These capabilities produce demonstration data, not real analysis.
          </p>
          <ul className="mt-3 space-y-2">
            {Object.entries(caps.simulated_in_phase_1).map(([key, label]) => (
              <li key={key} className="simulated-banner">
                {label}
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}
