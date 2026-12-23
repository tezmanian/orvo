import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import type { ContainerSummary } from '@/lib/api/schemas';
import type { DialogState } from '@/lib/docker/confirm-dialog';
import { coreNavigation } from '@/lib/navigation';

vi.mock('next/navigation', () => ({ usePathname: () => '/docker/abc' }));
vi.mock('next/link', () => ({
  default: ({ href, children, ...rest }: { href: string; children: React.ReactNode }) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}));

const noop = () => undefined;

describe('AppSidebar', async () => {
  const { AppSidebar } = await import('./app-sidebar');
  it('renders only the core entries and marks the active one', () => {
    const html = renderToStaticMarkup(<AppSidebar items={coreNavigation} />);
    expect((html.match(/<a /g) ?? []).length).toBe(coreNavigation.length);
    expect((html.match(/aria-current="page"/g) ?? []).length).toBe(1);
    expect(html).toMatch(/aria-current="page"[^>]*>Workloads</);
  });
});

describe('Topbar', async () => {
  const { Topbar } = await import('./topbar');
  it('shows the search button with its shortcut', () => {
    const html = renderToStaticMarkup(
      <Topbar username="ada" menuOpen={false} onToggleMenu={noop} />,
    );
    expect(html).toContain('Search or jump');
    expect(html).toContain('aria-keyshortcuts="Control+K Meta+K"');
  });
});

const container: ContainerSummary = {
  id: 'abc123',
  name: 'web',
  image: 'nginx',
  state: 'running',
  status: 'Up 2 hours',
  created: 0,
  ports: [],
} as unknown as ContainerSummary;

describe('ContainersTable', async () => {
  const { ContainersTable } = await import('./docker/containers-table');
  it('shows a status word and ellipsis actions', () => {
    const html = renderToStaticMarkup(
      <ContainersTable
        view={{ kind: 'ready', rows: [container] } as never}
        sort={{ key: 'name', direction: 'asc' }}
        onSort={noop}
        role="admin"
        now={new Date()}
        onSelect={noop}
        onAction={noop}
      />,
    );
    expect(html).toContain('Running');
    expect(html).toContain('Stop…');
    expect(html).toContain('Restart…');
    expect(html).toContain('orvo-table');
  });
});

describe('ConfirmDialog', async () => {
  const { ConfirmDialog } = await import('./docker/confirm-dialog');
  it('names container and host in the title', () => {
    const state: DialogState = {
      kind: 'confirming',
      action: 'stop',
      attempt: 1,
      target: { host: 'pve1', id: 'abc123', name: 'web' },
    };
    const html = renderToStaticMarkup(
      <ConfirmDialog state={state} dispatch={noop} onDone={noop} />,
    );
    expect(html).toContain('Stop container &quot;web&quot; on host &quot;pve1&quot;?');
  });
});

describe('Credential and agent dialogs', async () => {
  const { DeleteCredentialDialog } = await import('./credentials/delete-credential-dialog');
  const { RevokeAgentDialog } = await import('./agents/revoke-agent-dialog');
  it('name the credential', () => {
    const entry = { id: '1', name: 'proxmox-token', type: 'token', created: '', updated: '' };
    const html = renderToStaticMarkup(
      <DeleteCredentialDialog
        state={{ kind: 'confirming', entry } as never}
        dispatch={noop}
        onDeleted={noop}
      />,
    );
    expect(html).toContain('Delete credential &quot;proxmox-token&quot;?');
  });
  it('name the agent', () => {
    const agent = { id: '1', name: 'pve1-agent', status: 'active' };
    const html = renderToStaticMarkup(
      <RevokeAgentDialog
        state={{ kind: 'confirming', agent } as never}
        dispatch={noop}
        onRevoked={noop}
      />,
    );
    expect(html).toContain('Revoke agent &quot;pve1-agent&quot;?');
  });
});
