import Link from 'next/link';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';

/** Minimal settings overview: one link per settings page. */
export default function SettingsPage() {
  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-semibold">Settings</h1>
      <Card>
        <CardHeader>
          <CardTitle>
            <Link href="/settings/credentials" className="underline-offset-4 hover:underline">
              Credentials
            </Link>
          </CardTitle>
          <CardDescription>Manage the secrets the executor uses (admins only).</CardDescription>
        </CardHeader>
        <CardContent />
      </Card>
    </div>
  );
}
