'use client';

import { useEffect, useState, type FormEvent } from 'react';
import { Alert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { FormField } from '@/components/form-field';
import { TotpQr } from '@/components/totp-qr';
import {
  MIN_PASSWORD_LENGTH,
  api,
  describeError,
  setupInputSchema,
  totpCodeSchema,
  type TotpEnrollResponse,
} from '@/lib/api';

type Step = 'account' | 'enroll';
type FieldErrors = Partial<Record<'token' | 'username' | 'password' | 'code', string>>;

/**
 * First-run setup: (1) create the admin with the setup token from the API log,
 * then (2) enrol TOTP. `initialStep="enroll"` resumes an interrupted enrolment.
 */
export function SetupForm({ initialStep }: { initialStep: Step }) {
  const [step, setStep] = useState<Step>(initialStep);
  const [enrollment, setEnrollment] = useState<TotpEnrollResponse | null>(null);
  const [errors, setErrors] = useState<FieldErrors>({});
  const [formError, setFormError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (step !== 'enroll' || enrollment !== null) return;
    let cancelled = false;
    api
      .enrollTotp()
      .then((result) => {
        if (!cancelled) setEnrollment(result);
      })
      .catch((cause: unknown) => {
        if (!cancelled) setFormError(describeError(cause));
      });
    return () => {
      cancelled = true;
    };
  }, [step, enrollment]);

  async function onCreateAccount(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const parsed = setupInputSchema.safeParse({
      token: String(data.get('token') ?? ''),
      username: String(data.get('username') ?? ''),
      password: String(data.get('password') ?? ''),
    });
    if (!parsed.success) {
      const next: FieldErrors = {};
      for (const issue of parsed.error.issues) {
        const key = issue.path[0];
        if (key === 'token' || key === 'username' || key === 'password') {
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
      await api.setup(parsed.data);
      // The session is needed for the enrolment; the user has no 2FA yet, so no code.
      await api.login({ username: parsed.data.username, password: parsed.data.password });
      setStep('enroll');
    } catch (cause) {
      setFormError(describeError(cause));
    } finally {
      setBusy(false);
    }
  }

  async function onConfirm(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const code = totpCodeSchema.safeParse(
      String(new FormData(event.currentTarget).get('code') ?? ''),
    );
    if (!code.success) {
      setErrors({ code: code.error.issues[0]?.message ?? 'Enter the 6-digit code' });
      return;
    }
    setErrors({});
    setFormError(null);
    setBusy(true);
    try {
      await api.verifyTotp(code.data);
      window.location.assign('/');
    } catch (cause) {
      setFormError(describeError(cause));
      setBusy(false);
    }
  }

  if (step === 'account') {
    return (
      <form onSubmit={(event) => void onCreateAccount(event)} noValidate className="space-y-4">
        {formError ? <Alert variant="destructive">{formError}</Alert> : null}
        <FormField
          id="token"
          name="token"
          label="Setup token"
          hint="Printed in the API log on first start."
          autoComplete="off"
          spellCheck={false}
          required
          error={errors.token}
        />
        <FormField
          id="username"
          name="username"
          label="Username"
          hint="Letters, digits, dot, underscore and dash; at least 3 characters."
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
          hint={`At least ${MIN_PASSWORD_LENGTH} characters.`}
          autoComplete="new-password"
          required
          error={errors.password}
        />
        <Button type="submit" className="w-full" disabled={busy}>
          {busy ? 'Creating…' : 'Create administrator'}
        </Button>
      </form>
    );
  }

  return (
    <form onSubmit={(event) => void onConfirm(event)} noValidate className="space-y-4">
      {formError ? <Alert variant="destructive">{formError}</Alert> : null}
      {enrollment ? (
        <div className="space-y-3">
          <p className="text-sm text-muted-foreground">
            Scan the QR code with an authenticator app, then enter the 6-digit code it shows.
          </p>
          <div className="flex justify-center">
            <TotpQr value={enrollment.otpauthUri} label="QR code for two-factor authentication" />
          </div>
          <p className="text-sm text-muted-foreground">
            Cannot scan? Enter this key manually:{' '}
            <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-foreground break-all">
              {enrollment.secret}
            </code>
          </p>
        </div>
      ) : formError ? null : (
        <p className="text-sm text-muted-foreground" role="status">
          Preparing two-factor setup…
        </p>
      )}
      <FormField
        id="code"
        name="code"
        label="Authentication code"
        inputMode="numeric"
        autoComplete="one-time-code"
        maxLength={6}
        required
        error={errors.code}
      />
      <Button type="submit" className="w-full" disabled={busy || enrollment === null}>
        {busy ? 'Verifying…' : 'Confirm and finish'}
      </Button>
    </form>
  );
}
