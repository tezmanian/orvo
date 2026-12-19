import Link from 'next/link';
import { StatusBadge } from '@/components/ui/status-badge';
import type { PluginSummary } from '@/lib/dashboard/summary';

/** "Needs attention": plugins in a warning state. Text only; empty state is explicit. */
export function AttentionList({ items }: { items: readonly PluginSummary[] }) {
  return (
    <section aria-labelledby="attention-heading" className="space-y-3">
      <h2 id="attention-heading" className="font-display text-lg font-semibold">
        Needs attention
      </h2>
      {items.length === 0 ? (
        <p className="text-sm text-text-muted">Nothing needs your attention.</p>
      ) : (
        <ul className="divide-y divide-line rounded-panel border border-line bg-surface">
          {items.map((item) => (
            <li
              key={item.id}
              className="flex min-h-control items-center justify-between gap-3 px-4"
            >
              <span className="flex min-w-0 items-center gap-3">
                <StatusBadge state={item.status} />
                <span className="truncate text-sm">{item.name}</span>
              </span>
              <Link
                href={item.link.href}
                className="text-sm text-signal underline-offset-4 hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-signal"
              >
                {item.link.label}
              </Link>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
