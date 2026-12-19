'use client';

import { useCallback, useEffect, useReducer, useState } from 'react';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { pluginsApi } from '@/lib/api';
import { describePluginError } from '@/lib/api/errors';
import type { PluginListResponse, PluginView } from '@/lib/api/schemas';
import {
  approveReducer,
  initialApproveState,
  runSimpleAction,
  type PluginAction,
} from '@/lib/plugins/logic';
import { ApprovePluginDialog } from './approve-plugin-dialog';
import { PluginsTable } from './plugins-table';

export function PluginsManager() {
  const [data, setData] = useState<PluginListResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [approveState, dispatchApprove] = useReducer(approveReducer, initialApproveState);

  const reload = useCallback(() => {
    pluginsApi.list().then(
      (list) => {
        setData(list);
        setError(null);
      },
      (cause: unknown) => setError(describePluginError(cause)),
    );
  }, []);

  useEffect(() => {
    reload();
  }, [reload]);

  const rescan = useCallback(() => {
    setBusyId('*');
    pluginsApi.rescan().then(
      (list) => {
        setData(list);
        setError(null);
        setBusyId(null);
      },
      (cause: unknown) => {
        setError(describePluginError(cause));
        setBusyId(null);
      },
    );
  }, []);

  const onAction = useCallback(
    (plugin: PluginView, action: PluginAction) => {
      if (action === 'approve') {
        dispatchApprove({ type: 'open', plugin });
        return;
      }
      setBusyId(plugin.id);
      void runSimpleAction(action, plugin.id, pluginsApi).then((message) => {
        setBusyId(null);
        setError(message);
        reload();
      });
    },
    [reload],
  );

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader className="flex-row items-center justify-between space-y-0">
          <CardTitle>Plugins</CardTitle>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={busyId !== null}
            onClick={rescan}
          >
            Rescan
          </Button>
        </CardHeader>
        <CardContent className="space-y-4">
          {error ? <Alert variant="destructive">{error}</Alert> : null}
          {data === null ? (
            error ? null : (
              <p className="text-sm text-muted-foreground">Loading…</p>
            )
          ) : (
            <PluginsTable plugins={data.plugins} busyId={busyId} onAction={onAction} />
          )}
        </CardContent>
      </Card>
      <ApprovePluginDialog state={approveState} dispatch={dispatchApprove} onFinished={reload} />
    </div>
  );
}
