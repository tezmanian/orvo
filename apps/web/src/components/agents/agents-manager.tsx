'use client';

import { useCallback, useEffect, useReducer, useState } from 'react';
import { Alert } from '@/components/ui/alert';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { agentsApi } from '@/lib/api';
import { describeAgentError } from '@/lib/api/errors';
import type { AgentListResponse } from '@/lib/api/schemas';
import { initialRevokeState, revokeReducer } from '@/lib/agents/logic';
import { AgentsTable } from './agents-table';
import { CreateTokenForm } from './create-token-form';
import { RevokeAgentDialog } from './revoke-agent-dialog';

export function AgentsManager() {
  const [data, setData] = useState<AgentListResponse | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [revokeState, dispatchRevoke] = useReducer(revokeReducer, initialRevokeState);

  const reload = useCallback(() => {
    agentsApi.list().then(
      (list) => {
        setData(list);
        setLoadError(null);
      },
      (cause: unknown) => setLoadError(describeAgentError(cause)),
    );
  }, []);

  useEffect(() => {
    reload();
  }, [reload]);

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle>Registered agents</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          {loadError ? <Alert variant="destructive">{loadError}</Alert> : null}
          {data === null ? (
            loadError ? null : (
              <p className="text-sm text-muted-foreground">Loading…</p>
            )
          ) : (
            <>
              <p className="text-sm text-muted-foreground">
                Open enrolment tokens: {data.openTokens}
              </p>
              <AgentsTable
                agents={data.agents}
                onRevoke={(agent) => dispatchRevoke({ type: 'open', agent })}
              />
            </>
          )}
        </CardContent>
      </Card>
      <Card>
        <CardContent className="pt-6">
          <CreateTokenForm onChanged={reload} />
        </CardContent>
      </Card>
      <RevokeAgentDialog state={revokeState} dispatch={dispatchRevoke} onRevoked={reload} />
    </div>
  );
}
