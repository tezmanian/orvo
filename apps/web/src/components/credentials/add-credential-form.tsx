'use client';

import { useState, type FormEvent } from 'react';
import { FormField } from '@/components/form-field';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { credentialsApi } from '@/lib/api';
import { CREDENTIAL_TYPES } from '@/lib/api/schemas';
import { parseCreateForm, submitSecretForm, type FieldErrors } from '@/lib/credentials/logic';
import { SecretField, clearSecret } from './secret-field';

export function AddCredentialForm({ onChanged }: { onChanged: () => void }) {
  const [type, setType] = useState('');
  const [errors, setErrors] = useState<FieldErrors>({});
  const [formError, setFormError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    setBusy(true);
    const outcome = await submitSecretForm(
      () => parseCreateForm(data),
      (input) => credentialsApi.create(input),
    );
    setBusy(false);
    // The secret leaves the form after every attempt that reached the API.
    if (outcome.clearSecret) clearSecret(form);
    if (outcome.status === 'invalid') {
      setErrors(outcome.errors);
      setFormError(null);
      return;
    }
    setErrors({});
    if (outcome.status === 'error') {
      setFormError(outcome.message);
      return;
    }
    setFormError(null);
    setType('');
    onChanged();
  }

  return (
    <form
      onSubmit={(event) => void onSubmit(event)}
      noValidate
      autoComplete="off"
      className="space-y-4"
    >
      <h2 className="text-lg font-semibold">Add credential</h2>
      {formError ? <Alert variant="destructive">{formError}</Alert> : null}
      <div className="space-y-2">
        <Label htmlFor="cred-type">Type</Label>
        <select
          id="cred-type"
          name="type"
          value={type}
          onChange={(event) => setType(event.target.value)}
          aria-invalid={errors.type ? true : undefined}
          className="h-9 w-full rounded-md border bg-background px-3 text-sm"
        >
          <option value="">Select a type</option>
          {CREDENTIAL_TYPES.map((value) => (
            <option key={value} value={value}>
              {value}
            </option>
          ))}
        </select>
        {errors.type ? <p className="text-xs text-red-300">{errors.type}</p> : null}
      </div>
      <FormField
        id="cred-name"
        name="name"
        label="Name"
        autoComplete="off"
        spellCheck={false}
        required
        error={errors.name}
      />
      <SecretField id="cred-secret" multiline={type === 'kubeconfig'} error={errors.secret} />
      <Button type="submit" disabled={busy}>
        {busy ? 'Saving…' : 'Add credential'}
      </Button>
    </form>
  );
}
