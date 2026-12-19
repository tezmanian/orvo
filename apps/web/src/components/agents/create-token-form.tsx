'use client';

import { useReducer, useState, type FormEvent } from 'react';
import { FormField } from '@/components/form-field';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { agentsApi } from '@/lib/api';
import {
  describeExpiry,
  initialTokenState,
  parseCreateTokenForm,
  runTokenCreation,
  tokenReducer,
} from '@/lib/agents/logic';

/**
 * Creates an enrolment token and shows it once. The token is held only in the
 * reducer state; dismissing the panel or leaving the page drops it.
 */
export function CreateTokenForm({ onChanged }: { onChanged: () => void }) {
  const [state, dispatch] = useReducer(tokenReducer, initialTokenState);
  const [fieldError, setFieldError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  // The token exists only in this reducer state: unmounting (leaving the page) drops it.

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const parsed = parseCreateTokenForm(new FormData(form));
    if (!parsed.ok) {
      setFieldError(parsed.error);
      return;
    }
    setFieldError(null);
    setCopied(false);
    dispatch({ type: 'submit' });
    const result = await runTokenCreation(parsed.value, (input) => agentsApi.createToken(input));
    dispatch(result);
    if (result.type === 'created') {
      form.reset();
      onChanged();
    }
  }

  async function copy(token: string) {
    try {
      await navigator.clipboard.writeText(token);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  }

  return (
    <div className="space-y-4">
      <form
        onSubmit={(event) => void onSubmit(event)}
        noValidate
        autoComplete="off"
        className="space-y-4"
      >
        <h2 className="text-lg font-semibold">Create enrolment token</h2>
        {state.kind === 'failed' ? <Alert variant="destructive">{state.message}</Alert> : null}
        <FormField
          id="agent-name"
          name="name"
          label="Agent name"
          autoComplete="off"
          spellCheck={false}
          required
          error={fieldError ?? undefined}
        />
        <Button type="submit" disabled={state.kind === 'creating' || state.kind === 'shown'}>
          {state.kind === 'creating' ? 'Creating…' : 'Create token'}
        </Button>
      </form>
      {state.kind === 'shown' ? (
        <Alert>
          <div className="space-y-3">
            <p className="text-sm font-medium">
              Token for {state.token.name}. It is shown only once and cannot be displayed again.
            </p>
            <code className="block break-all rounded-md border bg-background p-2 text-xs">
              {state.token.token}
            </code>
            <p className="text-sm">
              Valid until {describeExpiry(state.token.expiresAt, new Date())}. It can be used once.
            </p>
            <div className="flex gap-2">
              <Button type="button" variant="outline" onClick={() => void copy(state.token.token)}>
                {copied ? 'Copied' : 'Copy'}
              </Button>
              <Button type="button" onClick={() => dispatch({ type: 'dismiss' })}>
                Done
              </Button>
            </div>
          </div>
        </Alert>
      ) : null}
    </div>
  );
}
