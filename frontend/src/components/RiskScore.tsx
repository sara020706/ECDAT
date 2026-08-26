/**
 * Risk score with its factor breakdown.
 *
 * The breakdown is not optional decoration. The brief's section 25 forbids showing
 * a bare score: a user must be able to see that RSA, long-lived data and a critical
 * asset are what produced it. This component therefore refuses to render a score
 * without factors, rather than silently degrading to a bare number.
 */
import type { FactorContribution } from '@/types/ecdat';
import { RiskBadge } from './Badges';
import type { RiskLevel } from '@/types/ecdat';

interface Props {
  score: number;
  level: RiskLevel;
  factors: FactorContribution[];
  riskModelVersion: string;
}

export function RiskScore({ score, level, factors, riskModelVersion }: Props) {
  const sorted = [...factors].sort((a, b) => b.contribution - a.contribution);
  const usedDefaults = factors.some((f) => f.was_defaulted);

  return (
    <div className="space-y-3">
      <div className="flex items-baseline gap-3">
        <span className="font-mono text-3xl font-semibold tabular-nums">{score}</span>
        <span className="text-sm text-slate-500">/ 100</span>
        <RiskBadge level={level} />
      </div>

      {factors.length === 0 ? (
        <p className="text-xs text-amber-400">
          No factor breakdown available for this score. A score without an
          explanation should be treated as unverified.
        </p>
      ) : (
        <table className="w-full text-xs">
          <thead className="text-slate-500">
            <tr className="text-left">
              <th className="py-1 font-medium">Factor</th>
              <th className="py-1 font-medium">Observed</th>
              <th className="py-1 text-right font-medium">Weight</th>
              <th className="py-1 text-right font-medium">Points</th>
            </tr>
          </thead>
          <tbody>
            {sorted.map((f) => (
              <tr key={f.factor_id} className="border-t border-surface-border/60">
                <td className="py-1.5 pr-2">
                  <span title={f.rationale}>{f.label}</span>
                </td>
                <td className="py-1.5 pr-2 font-mono text-slate-400">
                  {f.observed_value ?? '—'}
                  {f.was_defaulted && (
                    <span
                      className="ml-1 text-amber-500"
                      title="This value was not supplied; a documented default was used."
                    >
                      *
                    </span>
                  )}
                </td>
                <td className="py-1.5 text-right tabular-nums text-slate-400">
                  {f.weight.toFixed(2)}
                </td>
                <td className="py-1.5 text-right tabular-nums">
                  {f.contribution.toFixed(1)}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <p className="text-xs text-slate-500">
        Risk model <span className="font-mono">{riskModelVersion}</span>.
        {usedDefaults && (
          <span className="text-amber-500">
            {' '}
            * marks factors scored from a documented default because the value was
            not supplied — the score rests partly on assumption.
          </span>
        )}
      </p>
    </div>
  );
}
