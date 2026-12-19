import type { RecentAction } from '@/lib/dashboard/summary';

/** "Recent actions": newest first, text only; empty state is explicit. */
export function RecentActions({ actions }: { actions: readonly RecentAction[] }) {
  return (
    <section aria-labelledby="recent-heading" className="space-y-3">
      <h2 id="recent-heading" className="font-display text-lg font-semibold">
        Recent actions
      </h2>
      {actions.length === 0 ? (
        <p className="text-sm text-text-muted">No actions yet.</p>
      ) : (
        <ul className="divide-y divide-line rounded-panel border border-line bg-surface">
          {actions.map((a, i) => (
            <li key={`${a.at}-${i}`} className="flex min-h-control items-center gap-3 px-4 text-sm">
              <time dateTime={a.at} className="shrink-0 font-mono text-xs text-text-muted">
                {a.at}
              </time>
              <span className="min-w-0 flex-1 truncate">
                {a.plugin}: {a.action}
              </span>
              <span className="shrink-0 text-text-muted">
                {a.result === 'success' ? 'Succeeded' : 'Failed'}
              </span>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
