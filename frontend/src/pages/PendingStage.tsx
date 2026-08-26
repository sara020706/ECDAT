/**
 * Placeholder for pages whose backing capability is not yet implemented.
 *
 * Deliberately explicit rather than an empty table or a spinner. A crypto
 * inventory page showing zero rows would read as "no cryptography found", which
 * is a materially misleading claim for a discovery tool to make. Naming the stage
 * that delivers the feature keeps the demo honest.
 */
interface Props {
  title: string;
  description: string;
  stage: string;
  planned: string[];
  simulatedNotice?: string;
}

export function PendingStage({
  title,
  description,
  stage,
  planned,
  simulatedNotice,
}: Props) {
  return (
    <div className="space-y-5">
      <header>
        <h2 className="text-xl font-semibold text-slate-100">{title}</h2>
        <p className="mt-1 text-sm text-slate-400">{description}</p>
      </header>

      {simulatedNotice && <div className="simulated-banner">{simulatedNotice}</div>}

      <div className="panel p-4">
        <p className="text-sm text-slate-300">
          Not yet implemented — scheduled for <strong>{stage}</strong>.
        </p>
        <p className="mt-1 text-xs text-slate-500">
          This page shows no data rather than an empty result, so that an
          unimplemented capability is never mistaken for a clean finding.
        </p>

        <h3 className="mt-4 text-xs font-medium uppercase tracking-wide text-slate-500">
          Planned for this page
        </h3>
        <ul className="mt-2 space-y-1 text-sm text-slate-400">
          {planned.map((item) => (
            <li key={item} className="flex gap-2">
              <span className="text-slate-600">○</span>
              {item}
            </li>
          ))}
        </ul>
      </div>
    </div>
  );
}
