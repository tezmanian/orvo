import * as React from 'react';
import { cn } from '@/lib/utils';

/** Table with the shared Orvo style (see `.orvo-table` in globals.css). */
function Table({ className, ...props }: React.ComponentProps<'table'>) {
  return <table className={cn('orvo-table', className)} {...props} />;
}

export { Table };
