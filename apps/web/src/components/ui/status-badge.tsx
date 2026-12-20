import { statusInfo, type StatusRole } from '@/lib/status';
import { cn } from '@/lib/utils';

const dot: Record<StatusRole, string> = {
  signal: 'bg-signal',
  stopped: 'bg-stopped',
  warning: 'bg-warning',
  danger: 'bg-danger',
  muted: 'bg-text-faint',
};

/** Dot plus word: the state is never conveyed by colour alone. */
export function StatusBadge({ state, className }: { state: string; className?: string }) {
  const { label, role } = statusInfo(state);
  return (
    <span className={cn('inline-flex items-center gap-2 text-sm text-text', className)}>
      <span aria-hidden="true" className={cn('size-2 rounded-full', dot[role])} />
      {label}
    </span>
  );
}
