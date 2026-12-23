'use client';

import { useEffect, useState } from 'react';
import { pluginsApi } from '@/lib/api';
import type { PluginView } from '@/lib/api/schemas';
import { needsAttention, type PluginSummary, type RecentAction } from '@/lib/dashboard/summary';
import { AttentionList } from './attention-list';
import { PluginGrid } from './plugin-grid';
import { PluginSummaryCard } from './plugin-summary-card';
import { RecentActions } from './recent-actions';

/*
 * No summary source exists yet (#42): enabled plugins therefore render as
 * "Set up in settings" cards and the two lower sections stay empty.
 */
const summaries: Record<string, PluginSummary> = {};
const recentActions: RecentAction[] = [];

export function Dashboard() {
  const [plugins, setPlugins] = useState<PluginView[]>([]);

  useEffect(() => {
    // The plugin list is admin-only; on any error the dashboard just shows no cards.
    pluginsApi.list().then(
      (list) => setPlugins(list.plugins.filter((p) => p.state === 'enabled')),
      () => setPlugins([]),
    );
  }, []);

  return (
    <div className="space-y-8">
      {plugins.length === 0 ? (
        <p className="text-sm text-text-muted">No plugins are enabled yet.</p>
      ) : (
        <PluginGrid>
          {plugins.map((p) => (
            <PluginSummaryCard
              key={p.id}
              name={p.name ?? p.id}
              summary={summaries[p.pluginId ?? p.id] ?? null}
            />
          ))}
        </PluginGrid>
      )}
      <AttentionList items={needsAttention(Object.values(summaries))} />
      <RecentActions actions={recentActions} />
    </div>
  );
}
