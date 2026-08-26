/**
 * Knowledge base explorer.
 *
 * Fully functional in Stage 1, because the knowledge base is complete. It exists to
 * make the classification chain auditable: a user reading "QUANTUM_VULNERABLE" can
 * expand the entry and see the attack mechanism and the standards document behind
 * it. That is what separates an explainable assessment from a bare assertion.
 */
import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { api } from '@/services/api';
import { QuantumBadge } from '@/components/Badges';
import type { QuantumClassification } from '@/types/ecdat';

const FILTERS: (QuantumClassification | 'ALL')[] = [
  'ALL',
  'QUANTUM_VULNERABLE',
  'QUANTUM_IMPACT',
  'QUANTUM_RESILIENT',
  'PQC_NATIVE',
];

export function KnowledgeExplorer() {
  const [filter, setFilter] = useState<QuantumClassification | 'ALL'>('ALL');
  const [expanded, setExpanded] = useState<string | null>(null);

  const { data, isLoading } = useQuery({
    queryKey: ['algorithms', filter],
    queryFn: () =>
      api.algorithms(filter === 'ALL' ? undefined : { quantum_classification: filter }),
  });

  return (
    <div className="space-y-5">
      <header>
        <h2 className="text-xl font-semibold text-slate-100">Knowledge Base</h2>
        <p className="mt-1 text-sm text-slate-400">
          Every classification carries its mechanism and citations. No cryptographic
          claim appears here without a source.
        </p>
      </header>

      <div className="flex flex-wrap gap-1.5">
        {FILTERS.map((f) => (
          <button
            key={f}
            onClick={() => setFilter(f)}
            className={`rounded border px-2.5 py-1 text-xs transition-colors ${
              filter === f
                ? 'border-slate-500 bg-slate-700/60 text-slate-100'
                : 'border-surface-border text-slate-400 hover:text-slate-200'
            }`}
          >
            {f.replace(/_/g, ' ')}
          </button>
        ))}
      </div>

      {isLoading && <p className="text-sm text-slate-500">Loading…</p>}

      {data && (
        <>
          <p className="text-xs text-slate-500">
            {data.count} algorithm{data.count === 1 ? '' : 's'} · knowledge base{' '}
            <span className="font-mono">{data.knowledge_base_version}</span>
          </p>

          <ul className="space-y-2">
            {data.algorithms.map((algo) => {
              const open = expanded === algo.id;
              return (
                <li key={algo.id} className="panel overflow-hidden">
                  <button
                    onClick={() => setExpanded(open ? null : algo.id)}
                    className="flex w-full items-center gap-3 px-4 py-3 text-left hover:bg-slate-800/30"
                  >
                    <span className="font-medium text-slate-200">
                      {algo.display_name}
                    </span>
                    <span className="font-mono text-xs text-slate-500">
                      {algo.family}
                    </span>
                    <QuantumBadge value={algo.quantum_classification} />
                    {algo.deprecated && (
                      <span className="rounded border border-red-800/60 bg-red-950/40 px-2 py-0.5 text-xs text-red-300">
                        deprecated
                      </span>
                    )}
                    <span className="ml-auto text-slate-500">{open ? '−' : '+'}</span>
                  </button>

                  {open && (
                    <div className="space-y-3 border-t border-surface-border px-4 py-3 text-sm">
                      {algo.quantum_rationale && (
                        <div>
                          <h4 className="text-xs font-medium uppercase tracking-wide text-slate-500">
                            Why this classification
                          </h4>
                          <p className="mt-1 leading-relaxed text-slate-300">
                            {algo.quantum_rationale}
                          </p>
                        </div>
                      )}

                      {algo.standard_status && (
                        <div>
                          <h4 className="text-xs font-medium uppercase tracking-wide text-slate-500">
                            Standardisation
                          </h4>
                          <p className="mt-1 text-slate-300">{algo.standard_status}</p>
                        </div>
                      )}

                      {algo.deprecation_note && (
                        <div>
                          <h4 className="text-xs font-medium uppercase tracking-wide text-slate-500">
                            Deprecation
                          </h4>
                          <p className="mt-1 text-slate-300">{algo.deprecation_note}</p>
                        </div>
                      )}

                      {algo.key_size_bands.length > 0 && (
                        <div>
                          <h4 className="text-xs font-medium uppercase tracking-wide text-slate-500">
                            Key size bands
                          </h4>
                          <table className="mt-1 w-full text-xs">
                            <tbody>
                              {algo.key_size_bands.map((b, i) => (
                                <tr
                                  key={i}
                                  className="border-t border-surface-border/60"
                                >
                                  <td className="whitespace-nowrap py-1 pr-3 font-mono text-slate-400">
                                    {b.min ?? 0}
                                    {'–'}
                                    {b.max_exclusive ?? '∞'}
                                  </td>
                                  <td className="py-1 pr-3 text-slate-300">
                                    {b.classical_strength}
                                  </td>
                                  <td className="py-1 text-slate-500">{b.note}</td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      )}

                      {algo.references.length > 0 && (
                        <div>
                          <h4 className="text-xs font-medium uppercase tracking-wide text-slate-500">
                            References
                          </h4>
                          <ul className="mt-1 space-y-0.5">
                            {algo.references.map((r) => (
                              <li key={r.label} className="text-xs">
                                {r.url ? (
                                  <a
                                    href={r.url}
                                    target="_blank"
                                    rel="noreferrer"
                                    className="text-blue-400 hover:underline"
                                  >
                                    {r.label}
                                  </a>
                                ) : (
                                  <span className="text-slate-400">{r.label}</span>
                                )}
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        </>
      )}
    </div>
  );
}
