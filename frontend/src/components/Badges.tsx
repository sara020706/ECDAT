/**
 * Risk and quantum-classification badges.
 *
 * Colour is derived from the value via a lookup rather than passed in by callers,
 * so the same classification always renders identically across the application.
 * Inconsistent risk colouring in a security tool is a correctness problem, not a
 * styling preference.
 */
import type { QuantumClassification, RiskLevel } from '@/types/ecdat';

const RISK_STYLES: Record<RiskLevel, string> = {
  CRITICAL: 'bg-risk-critical/15 text-red-300 border-risk-critical/50',
  HIGH: 'bg-risk-high/15 text-orange-300 border-risk-high/50',
  MEDIUM: 'bg-risk-medium/15 text-amber-300 border-risk-medium/50',
  LOW: 'bg-risk-low/15 text-emerald-300 border-risk-low/50',
  UNKNOWN: 'bg-risk-unknown/15 text-slate-300 border-risk-unknown/50',
};

const QUANTUM_STYLES: Record<QuantumClassification, string> = {
  QUANTUM_VULNERABLE: 'bg-quantum-vulnerable/15 text-red-300 border-quantum-vulnerable/50',
  QUANTUM_IMPACT: 'bg-quantum-impact/15 text-amber-300 border-quantum-impact/50',
  QUANTUM_RESILIENT: 'bg-quantum-resilient/15 text-emerald-300 border-quantum-resilient/50',
  PQC_NATIVE: 'bg-quantum-pqc/15 text-blue-300 border-quantum-pqc/50',
  UNKNOWN: 'bg-quantum-unknown/15 text-slate-300 border-quantum-unknown/50',
};

const BASE =
  'inline-flex items-center rounded border px-2 py-0.5 text-xs font-medium tracking-wide';

export function RiskBadge({ level }: { level: RiskLevel }) {
  return <span className={`${BASE} ${RISK_STYLES[level]}`}>{level}</span>;
}

export function QuantumBadge({ value }: { value: QuantumClassification }) {
  return (
    <span className={`${BASE} ${QUANTUM_STYLES[value]}`}>{value.replace(/_/g, ' ')}</span>
  );
}

/** Marks findings that did not come from analysis of real input. */
export function SimulatedBadge({ label }: { label?: string }) {
  return (
    <span className={`${BASE} border-amber-600/50 bg-amber-950/40 text-amber-300`}>
      {label ?? 'SIMULATED'}
    </span>
  );
}

/**
 * Renders a key size, or an explicit "unknown".
 *
 * ECDAT never invents a key size, so the UI must not imply one either -- an em
 * dash or a blank cell would read as "not applicable" rather than "not determined".
 */
export function KeySize({ bits }: { bits: number | null }) {
  if (bits === null) {
    return <span className="text-slate-500 italic">unknown</span>;
  }
  return <span className="font-mono">{bits}</span>;
}
