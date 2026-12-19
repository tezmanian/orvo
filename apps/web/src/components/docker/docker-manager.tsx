'use client';

import { useCallback, useEffect, useReducer, useRef, useState } from 'react';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { dockerApi } from '@/lib/api';
import { describeDockerError } from '@/lib/api/errors';
import type { ContainerList, ContainerSummary, DockerAction } from '@/lib/api/schemas';
import { dialogReducer, initialDialogState } from '@/lib/docker/confirm-dialog';
import {
  STATUS_FILTERS,
  deriveTableView,
  initialFilter,
  initialSort,
  toggleSort,
  truncatedNotice,
  type SortKey,
  type StatusFilter,
} from '@/lib/docker/table-state';
import { ConfirmDialog } from './confirm-dialog';
import { ContainerDrawer } from './container-drawer';
import { ContainersTable } from './containers-table';

export function DockerManager({ role }: { role: string | null }) {
  const [hosts, setHosts] = useState<string[] | null>(null);
  const [host, setHost] = useState<string | null>(null);
  const [all, setAll] = useState(false);
  const [list, setList] = useState<ContainerList | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState(initialFilter);
  const [sort, setSort] = useState(initialSort);
  const [selected, setSelected] = useState<string | null>(null);
  const [dialog, dispatch] = useReducer(dialogReducer, initialDialogState);
  const latest = useRef(0);

  useEffect(() => {
    dockerApi.listHosts().then(
      (names) => {
        setHosts(names);
        setHost((current) => current ?? names[0] ?? null);
      },
      (cause: unknown) => {
        setHosts([]);
        setError(describeDockerError(cause));
      },
    );
  }, []);

  const reload = useCallback(() => {
    if (host === null) return;
    const ticket = ++latest.current;
    setLoading(true);
    dockerApi.listContainers(host, all).then(
      (result) => {
        if (ticket !== latest.current) return;
        setList(result);
        setError(null);
        setLoading(false);
      },
      (cause: unknown) => {
        if (ticket !== latest.current) return;
        setError(describeDockerError(cause));
        setLoading(false);
      },
    );
  }, [host, all]);

  useEffect(() => {
    setList(null);
    setSelected(null);
    reload();
    return () => {
      latest.current++;
    };
  }, [reload]);

  const view = deriveTableView({
    loading,
    error,
    containers: list?.containers ?? null,
    filter,
    sort,
  });
  const notice = truncatedNotice(list?.truncated);

  if (hosts !== null && hosts.length === 0 && error === null) {
    return <Alert>No Docker hosts are configured in the executor.</Alert>;
  }

  return (
    <div className="space-y-4">
      <Card>
        <CardContent className="space-y-4 pt-6">
          <div className="flex flex-wrap items-end gap-3">
            <label className="space-y-1 text-sm">
              <span className="block text-muted-foreground">Host</span>
              <select
                className="h-9 rounded-md border bg-background px-2"
                value={host ?? ''}
                onChange={(event) => setHost(event.target.value)}
                disabled={hosts === null || hosts.length === 0}
              >
                {(hosts ?? []).map((name) => (
                  <option key={name} value={name}>
                    {name}
                  </option>
                ))}
              </select>
            </label>
            <label className="space-y-1 text-sm">
              <span className="block text-muted-foreground">Search</span>
              <Input
                type="search"
                placeholder="Name, image or ID"
                value={filter.search}
                onChange={(event) => setFilter({ ...filter, search: event.target.value })}
              />
            </label>
            <label className="space-y-1 text-sm">
              <span className="block text-muted-foreground">Status</span>
              <select
                className="h-9 rounded-md border bg-background px-2"
                value={filter.status}
                onChange={(event) =>
                  setFilter({ ...filter, status: event.target.value as StatusFilter })
                }
              >
                {STATUS_FILTERS.map((status) => (
                  <option key={status} value={status}>
                    {status}
                  </option>
                ))}
              </select>
            </label>
            <label className="flex h-9 items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={all}
                onChange={(event) => setAll(event.target.checked)}
              />
              Include stopped containers
            </label>
            <Button type="button" variant="outline" onClick={reload} disabled={host === null}>
              Reload
            </Button>
          </div>
          {error ? <Alert variant="destructive">{error}</Alert> : null}
          {notice ? <Alert>{notice}</Alert> : null}
          <ContainersTable
            view={view}
            sort={sort}
            onSort={(key: SortKey) => setSort((current) => toggleSort(current, key))}
            role={role}
            now={new Date()}
            onSelect={(container) => setSelected(container.id)}
            onAction={(action: DockerAction, container: ContainerSummary) =>
              host !== null &&
              dispatch({
                type: 'request',
                action,
                role,
                target: { host, id: container.id, name: container.name },
              })
            }
          />
        </CardContent>
      </Card>
      {host !== null && selected !== null ? (
        <ContainerDrawer host={host} id={selected} onClose={() => setSelected(null)} />
      ) : null}
      <ConfirmDialog state={dialog} dispatch={dispatch} onDone={reload} />
    </div>
  );
}
