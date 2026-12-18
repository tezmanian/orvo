'use client';

import { useState, type FormEvent } from 'react';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Dialog } from '@/components/ui/dialog';
import { credentialsApi } from '@/lib/api';
import type { CredentialMetadata } from '@/lib/api/schemas';
import { parseReplaceForm, submitSecretForm, type FieldErrors } from '@/lib/credentials/logic';
import { SecretField, clearSecret } from './secret-field';

export function ReplaceSecretDialog({
  entry,
  onClose,
  onChanged,
}: {
  entry: CredentialMetadata | null;
  onClose: () => void;
  onChanged: () => void;
}) {
  return (
    <Dialog
      open={entry !== null}
      title={entry ? `Replace secret of "${entry.name}"` : 'Replace secret'}
      onClose={onClose}
    >
      {entry ? <ReplaceForm entry={entry} onClose={onClose} onChanged={onChanged} /> : null}
    </Dialog>
  );
}

function ReplaceForm({
  entry,
  onClose,
  onChanged,
}: {
  entry: CredentialMetadata;
  onClose: () => void;
  onChanged: () => void;
}) {
  const [errors, setErrors] = useState<FieldErrors>({});
  const [formError, setFormError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    setBusy(true);
    const outcome = await submitSecretForm(
      () => parseReplaceForm(data),
      (input) => credentialsApi.replace(entry.id, input),
    );
    setBusy(false);
    if (outcome.clearSecret) clearSecret(form);
    if (outcome.status === 'invalid') {
      setErrors(outcome.errors);
      return;
    }
    setErrors({});
    if (outcome.status === 'error') {
      setFormError(outcome.message);
      return;
    }
    onChanged();
    onClose();
  }

  return (
    <form
      onSubmit={(event) => void onSubmit(event)}
      noValidate
      autoComplete="off"
      className="space-y-4"
    >
      <p className="text-sm text-muted-foreground">
        The old secret is overwritten and cannot be shown again.
      </p>
      {formError ? <Alert variant="destructive">{formError}</Alert> : null}
      <SecretField
        id="replace-secret"
        multiline={entry.type === 'kubeconfig'}
        error={errors.secret}
      />
      <div className="flex justify-end gap-2">
        <Button type="button" variant="outline" onClick={onClose}>
          Cancel
        </Button>
        <Button type="submit" disabled={busy}>
          {busy ? 'Saving…' : 'Replace secret'}
        </Button>
      </div>
    </form>
  );
}
