import { redirect } from 'next/navigation';
import { LoginForm } from '@/components/login-form';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { decideAuthPage, safeNextPath } from '@/lib/route-protection';
import { getSession } from '@/lib/server-session';

export const metadata = { title: 'Sign in - Orvo' };

export default async function LoginPage({
  searchParams,
}: {
  searchParams: Promise<{ next?: string | string[] }>;
}) {
  const decision = decideAuthPage('/login', await getSession());
  if (decision.action === 'redirect') {
    redirect(decision.to);
  }
  const { next } = await searchParams;
  return (
    <Card>
      <CardHeader>
        <CardTitle className="text-xl">Sign in to Orvo</CardTitle>
        <CardDescription>
          First start? Complete the{' '}
          <a className="underline" href="/setup">
            setup
          </a>{' '}
          first.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <LoginForm next={safeNextPath(Array.isArray(next) ? next[0] : next)} />
      </CardContent>
    </Card>
  );
}
