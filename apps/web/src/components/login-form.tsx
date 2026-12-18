'use client';

import { useState, type FormEvent } from 'react';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { FormField } from '@/components/form-field';
import { api, describeError, loginInputSchema } from '@/lib/api';

type FieldErrors = Partial<Record<'username' | 'password' | 'totpCode', string>>;

export function LoginForm({ next }: { next: string }) {
  const [errors, setErrors] = useState<FieldErrors>({});
  const [formError, setFormError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function onSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const code = String(data.get('totpCode') ?? '').trim();
    const parsed = loginInputSchema.safeParse({
      username: String(data.get('username') ?? ''),
      password: String(data.get('password') ?? ''),
      totpCode: code === '' ? undefined : code,
    });
    if (!parsed.success) {
      const next: FieldErrors = {};
      for (const issue of parsed.error.issues) {
        const key = issue.path[0];
        if (key === 'username' || key === 'password' || key === 'totpCode') {
          next[key] ??= issue.message;
        }
      }
      setErrors(next);
      setFormError(null);
      return;
    }
    setErrors({});
    setFormError(null);
    setBusy(true);
    try {
      await api.login(parsed.data);
      // Full navigation so the server layout re-checks the new session.
      window.location.assign(next);
    } catch (cause) {
      setFormError(describeError(cause));
      setBusy(false);
    }
  }

  return (
    <form onSubmit={(event) => void onSubmit(event)} noValidate className="space-y-4">
      {formError ? <Alert variant="destructive">{formError}</Alert> : null}
      <FormField
        id="username"
        name="username"
        label="Username"
        autoComplete="username"
        autoCapitalize="none"
        spellCheck={false}
        required
        error={errors.username}
      />
      <FormField
        id="password"
        name="password"
        type="password"
        label="Password"
        autoComplete="current-password"
        required
        error={errors.password}
      />
      <FormField
        id="totpCode"
        name="totpCode"
        label="Authentication code"
        hint="6-digit code from your authenticator app. Leave empty if two-factor is not set up yet."
        inputMode="numeric"
        autoComplete="one-time-code"
        maxLength={6}
        error={errors.totpCode}
      />
      <Button type="submit" className="w-full" disabled={busy}>
        {busy ? 'Signing in…' : 'Sign in'}
      </Button>
    </form>
  );
}
