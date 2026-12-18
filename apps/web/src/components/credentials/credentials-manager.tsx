'use client';

import { useCallback, useEffect, useReducer, useState } from 'react';
import { Alert } from '@/components/ui/alert';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { credentialsApi } from '@/lib/api';
import { describeCredentialError } from '@/lib/api/errors';
import type { CredentialMetadata } from '@/lib/api/schemas';
import { deleteReducer, initialDeleteState } from '@/lib/credentials/logic';
import { AddCredentialForm } from './add-credential-form';
import { CredentialsTable } from './credentials-table';
import { DeleteCredentialDialog } from './delete-credential-dialog';
import { ReplaceSecretDialog } from './replace-secret-dialog';

export function CredentialsManager() {
  const [entries, setEntries] = useState<CredentialMetadata[] | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [replacing, setReplacing] = useState<CredentialMetadata | null>(null);
  const [deleteState, dispatchDelete] = useReducer(deleteReducer, initialDeleteState);

  const reload = useCallback(() => {
    credentialsApi.list().then(
      (list) => {
        setEntries(list);
        setLoadError(null);
      },
      (cause: unknown) => setLoadError(describeCredentialError(cause)),
    );
  }, []);

  useEffect(() => {
    reload();
  }, [reload]);

  return (
    <div className="space-y-6">
      <Card>
        <CardHeader>
          <CardTitle>Stored credentials</CardTitle>
        </CardHeader>
        <CardContent className="space-y-4">
          <p className="text-sm text-muted-foreground">
            Secrets are write-only: they are encrypted by the executor and can never be shown again,
            only replaced or deleted.
          </p>
          {loadError ? <Alert variant="destructive">{loadError}</Alert> : null}
          {entries === null ? (
            loadError ? null : (
              <p className="text-sm text-muted-foreground">Loading…</p>
            )
          ) : (
            <CredentialsTable
              entries={entries}
              onReplace={setReplacing}
              onDelete={(entry) => dispatchDelete({ type: 'open', entry })}
            />
          )}
        </CardContent>
      </Card>
      <Card>
        <CardContent className="pt-6">
          <AddCredentialForm onChanged={reload} />
        </CardContent>
      </Card>
      <ReplaceSecretDialog
        entry={replacing}
        onClose={() => setReplacing(null)}
        onChanged={reload}
      />
      <DeleteCredentialDialog state={deleteState} dispatch={dispatchDelete} onDeleted={reload} />
    </div>
  );
}
