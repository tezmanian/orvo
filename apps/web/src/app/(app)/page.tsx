import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';

export default function OverviewPage() {
  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-semibold">Overview</h1>
      <Card>
        <CardHeader>
          <CardTitle>Welcome to Orvo</CardTitle>
          <CardDescription>
            Homelab management for Proxmox, Docker, Kubernetes and more - one plugin at a time.
          </CardDescription>
        </CardHeader>
        <CardContent className="text-sm text-muted-foreground">
          Nothing is connected yet. Plugin views will appear inside the existing sections.
        </CardContent>
      </Card>
    </div>
  );
}
