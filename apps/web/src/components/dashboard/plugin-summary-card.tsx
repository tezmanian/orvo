import Link from 'next/link';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { StatusBadge } from '@/components/ui/status-badge';
import { cardState, MAX_METRICS, type PluginSummary } from '@/lib/dashboard/summary';
import { cn } from '@/lib/utils';

const linkClass =
  'inline-flex min-h-control items-center rounded-control text-sm font-medium underline-offset-4 hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-signal';

/**
 * One card per enabled plugin. Without a summary (or when not configured) the
 * card is dimmed through text tokens (not opacity, to keep 4.5:1 contrast).
 * All plugin strings are rendered as text only.
 */
export function PluginSummaryCard({
  name,
  summary,
}: {
  name: string;
  summary?: PluginSummary | null;
}) {
  const state = cardState(summary);

  if (!summary || state === 'not-configured') {
    return (
      <Card data-state="not-configured" className="text-text-faint">
        <CardHeader>
          <div className="flex items-center gap-3">
            <span
              aria-hidden="true"
              className="flex size-10 items-center justify-center rounded-control border border-line font-mono text-sm"
            >
              {(summary?.abbr ?? name.slice(0, 2)).toUpperCase()}
            </span>
            <CardTitle className="text-text-faint">{summary?.name ?? name}</CardTitle>
          </div>
        </CardHeader>
        <CardContent className="space-y-2 text-sm">
          <p>Set up in settings</p>
          <Link href="/settings/plugins" className={cn(linkClass, 'text-text-muted')}>
            Open plugin settings
          </Link>
        </CardContent>
      </Card>
    );
  }

  return (
    <Card data-state={state}>
      <CardHeader>
        <div className="flex items-center gap-3">
          <span
            aria-hidden="true"
            className="flex size-10 items-center justify-center rounded-control border border-line font-mono text-sm text-text-muted"
          >
            {summary.abbr}
          </span>
          <div className="min-w-0 space-y-1">
            <CardTitle className="truncate">{summary.name}</CardTitle>
            <StatusBadge state={state} />
          </div>
        </div>
      </CardHeader>
      <CardContent className="space-y-3">
        <dl className="grid grid-cols-3 gap-3">
          {summary.metrics.slice(0, MAX_METRICS).map((m) => (
            <div key={m.label} className="min-w-0">
              <dt className="truncate text-xs text-text-muted">{m.label}</dt>
              <dd className="truncate text-lg font-semibold">{m.value}</dd>
            </div>
          ))}
        </dl>
        <Link href={summary.link.href} className={cn(linkClass, 'text-signal')}>
          {summary.link.label}
        </Link>
      </CardContent>
    </Card>
  );
}
