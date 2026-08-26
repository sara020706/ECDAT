/** Application shell: sidebar navigation plus a persistent version footer. */
import { NavLink, Outlet } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { api } from '@/services/api';

const NAV = [
  { to: '/', label: 'Overview', end: true },
  { to: '/inventory', label: 'Crypto Inventory' },
  { to: '/cbom', label: 'CBOM Explorer' },
  { to: '/quantum-risk', label: 'Quantum Risk' },
  { to: '/topology', label: 'Network Topology' },
  { to: '/knowledge', label: 'Knowledge Base' },
];

export function AppLayout() {
  const { data: health } = useQuery({
    queryKey: ['health'],
    queryFn: api.health,
    refetchInterval: 60_000,
  });

  return (
    <div className="flex min-h-screen">
      <aside className="flex w-60 flex-col border-r border-surface-border bg-surface-raised">
        <div className="border-b border-surface-border px-4 py-4">
          <h1 className="text-lg font-semibold tracking-tight text-slate-100">ECDAT</h1>
          <p className="mt-0.5 text-xs leading-snug text-slate-500">
            Cryptographic Discovery &amp; PQC Readiness
          </p>
        </div>

        <nav className="flex-1 space-y-0.5 p-2">
          {NAV.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.end}
              className={({ isActive }) =>
                `block rounded px-3 py-2 text-sm transition-colors ${
                  isActive
                    ? 'bg-slate-700/50 font-medium text-slate-100'
                    : 'text-slate-400 hover:bg-slate-800/40 hover:text-slate-200'
                }`
              }
            >
              {item.label}
            </NavLink>
          ))}
        </nav>

        {/* Versions stay visible at all times: an assessment is only meaningful
            relative to the knowledge base and risk model that produced it. */}
        <div className="space-y-1 border-t border-surface-border px-4 py-3 text-xs">
          <div className="flex items-center gap-1.5">
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                health?.status === 'healthy' ? 'bg-emerald-500' : 'bg-amber-500'
              }`}
            />
            <span className="text-slate-400">{health?.status ?? 'connecting…'}</span>
          </div>
          <p className="text-slate-500">
            KB <span className="font-mono">{health?.knowledge_base_version ?? '—'}</span>
          </p>
          <p className="text-slate-500">
            Risk <span className="font-mono">{health?.risk_model_version ?? '—'}</span>
          </p>
          <p className="pt-1 text-[10px] uppercase tracking-wider text-amber-600/80">
            Phase 1
          </p>
        </div>
      </aside>

      <main className="flex-1 overflow-auto">
        <div className="mx-auto max-w-7xl px-6 py-6">
          <Outlet />
        </div>
      </main>
    </div>
  );
}
