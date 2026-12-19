import type { ReactNode } from 'react';

/** Responsive grid: as many 300 px+ columns as fit. */
export function PluginGrid({ children }: { children: ReactNode }) {
  return (
    <div className="grid grid-cols-[repeat(auto-fill,minmax(300px,1fr))] gap-4">{children}</div>
  );
}
