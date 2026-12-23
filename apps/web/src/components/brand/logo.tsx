import { cn } from '@/lib/utils';

/** Orvo mark: a ring in the signal colour. Raw colours are allowed here (brand asset). */
export function LogoMark({ className, title }: { className?: string; title?: string }) {
  return (
    <svg
      viewBox="0 0 32 32"
      className={cn('size-6', className)}
      role={title ? 'img' : undefined}
      aria-label={title}
      aria-hidden={title ? undefined : true}
    >
      <circle cx="16" cy="16" r="9" fill="none" stroke="#3ddc97" strokeWidth="5" />
    </svg>
  );
}

/** Mark plus the "Orvo" wordmark; the mark is decorative next to the text. */
export function Logo({ className }: { className?: string }) {
  return (
    <span className={cn('inline-flex items-center gap-2', className)}>
      <LogoMark />
      <span className="font-display text-lg font-semibold tracking-tight">Orvo</span>
    </span>
  );
}
