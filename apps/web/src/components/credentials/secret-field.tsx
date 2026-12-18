import { Label } from '@/components/ui/label';
import { Input } from '@/components/ui/input';

/**
 * Uncontrolled secret input: the value lives only in the DOM until the form is
 * submitted and reset. A textarea (no masking) is used for kubeconfigs.
 */
export function SecretField({
  id,
  multiline,
  error,
}: {
  id: string;
  multiline: boolean;
  error: string | undefined;
}) {
  const common = {
    id,
    name: 'secret',
    autoComplete: multiline ? 'off' : 'new-password',
    spellCheck: false,
    required: true,
    'aria-invalid': error ? true : undefined,
    'aria-describedby': error ? `${id}-error` : undefined,
  } as const;
  return (
    <div className="space-y-2">
      <Label htmlFor={id}>Secret</Label>
      {multiline ? (
        <textarea
          {...common}
          rows={8}
          autoCapitalize="none"
          className="w-full rounded-md border bg-background px-3 py-2 font-mono text-sm"
        />
      ) : (
        <Input {...common} type="password" />
      )}
      {error ? (
        <p id={`${id}-error`} className="text-xs text-red-300">
          {error}
        </p>
      ) : null}
    </div>
  );
}

/** Empties the secret field of a form (the only field that is cleared after an attempt). */
export function clearSecret(form: HTMLFormElement): void {
  const field = form.elements.namedItem('secret');
  if (field instanceof HTMLInputElement || field instanceof HTMLTextAreaElement) {
    field.value = '';
  }
}
