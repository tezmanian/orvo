import { redirect } from 'next/navigation';
import { SetupForm } from '@/components/setup-form';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { decideAuthPage } from '@/lib/route-protection';
import { getSession } from '@/lib/server-session';

export const metadata = { title: 'Setup - Orvo' };

export default async function SetupPage() {
  const session = await getSession();
  const decision = decideAuthPage('/setup', session);
  if (decision.action === 'redirect') {
    redirect(decision.to);
  }
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-xl">Set up Orvo</CardTitle>
        <CardDescription>Create the administrator and enable two-factor login.</CardDescription>
      </CardHeader>
      <CardContent>
        <SetupForm initialStep={session ? 'enroll' : 'account'} />
      </CardContent>
    </Card>
  );
}
