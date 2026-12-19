'use client';

import { useEffect, useState } from 'react';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { dockerApi } from '@/lib/api';
import { describeDockerError } from '@/lib/api/errors';
import type { ContainerDetail } from '@/lib/api/schemas';
import { formatPorts, formatUptimeSince } from '@/lib/docker/table-state';
import { LogViewer } from './log-viewer';

/** Side panel with the inspect data and the live logs. Closes with the button or Escape. */
export function ContainerDrawer({
  host,
  id,
  onClose,
}: {
  host: string;
  id: string;
  onClose: () => void;
}) {
  const [detail, setDetail] = useState<ContainerDetail | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let live = true;
    setDetail(null);
    setError(null);
    dockerApi.inspect(host, id).then(
      (value) => {
        if (live) setDetail(value);
      },
      (cause: unknown) => {
        if (live) setError(describeDockerError(cause));
      },
    );
    return () => {
      live = false;
    };
  }, [host, id]);

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose();
    };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [onClose]);

  return (
    <aside
      role="dialog"
      aria-label="Container details"
      className="fixed inset-y-0 right-0 z-40 w-full max-w-2xl space-y-4 overflow-y-auto border-l bg-card p-6 text-card-foreground shadow-xl"
    >
      <div className="flex items-start justify-between gap-4">
        <h2 className="text-lg font-semibold break-all">{detail?.name ?? id}</h2>
        <Button type="button" size="sm" variant="outline" onClick={onClose}>
          Close
        </Button>
      </div>
      {error ? <Alert variant="destructive">{error}</Alert> : null}
      {detail === null && !error ? <p className="text-sm text-muted-foreground">Loading…</p> : null}
      {detail ? <Details detail={detail} /> : null}
      <section className="space-y-2">
        <h3 className="font-medium">Logs</h3>
        <LogViewer host={host} id={id} />
      </section>
    </aside>
  );
}

function Details({ detail }: { detail: ContainerDetail }) {
  const { state } = detail;
  const ports = formatPorts(detail.ports);
  const labels = Object.entries(detail.labels).sort(([a], [b]) => a.localeCompare(b));
  return (
    <div className="space-y-4 text-sm">
      <dl className="grid grid-cols-[8rem_1fr] gap-x-4 gap-y-1">
        <dt className="text-muted-foreground">Image</dt>
        <dd className="font-mono text-xs break-all">{detail.image}</dd>
        <dt className="text-muted-foreground">State</dt>
        <dd>{state.status}</dd>
        {state.health ? (
          <>
            <dt className="text-muted-foreground">Health</dt>
            <dd>{state.health}</dd>
          </>
        ) : null}
        <dt className="text-muted-foreground">Exit code</dt>
        <dd>{state.exitCode}</dd>
        {state.running ? (
          <>
            <dt className="text-muted-foreground">Uptime</dt>
            <dd>{formatUptimeSince(state.startedAt, new Date())}</dd>
          </>
        ) : null}
        <dt className="text-muted-foreground">Restart policy</dt>
        <dd>
          {detail.restartPolicy.name || 'no'}
          {detail.restartPolicy.maximumRetryCount > 0
            ? ` (max ${detail.restartPolicy.maximumRetryCount})`
            : ''}
        </dd>
        <dt className="text-muted-foreground">Ports</dt>
        <dd className="font-mono text-xs">{ports.join(', ') || '-'}</dd>
      </dl>

      <section>
        <h3 className="mb-1 font-medium">Mounts</h3>
        {detail.mounts.length === 0 ? (
          <p className="text-muted-foreground">None.</p>
        ) : (
          <ul className="space-y-1 font-mono text-xs">
            {detail.mounts.map((mount) => (
              <li key={`${mount.destination}`} className="break-all">
                {mount.name ?? mount.source} → {mount.destination} ({mount.type},{' '}
                {mount.readWrite ? 'rw' : 'ro'})
              </li>
            ))}
          </ul>
        )}
      </section>

      <section>
        <h3 className="mb-1 font-medium">Networks</h3>
        {detail.networks.length === 0 ? (
          <p className="text-muted-foreground">None.</p>
        ) : (
          <ul className="space-y-1 font-mono text-xs">
            {detail.networks.map((network) => (
              <li key={network.name}>
                {network.name}
                {network.ipAddress ? ` ${network.ipAddress}` : ''}
                {network.gateway ? ` (gw ${network.gateway})` : ''}
              </li>
            ))}
          </ul>
        )}
      </section>

      <section>
        <h3 className="mb-1 font-medium">Labels</h3>
        {labels.length === 0 ? (
          <p className="text-muted-foreground">None.</p>
        ) : (
          <ul className="space-y-1 font-mono text-xs">
            {labels.map(([key, value]) => (
              <li key={key} className="break-all">
                {key}={value}
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
