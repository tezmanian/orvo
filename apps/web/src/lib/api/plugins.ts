import { ApiClient } from './client';
import {
  pluginListResponseSchema,
  pluginViewSchema,
  type PluginListResponse,
  type PluginView,
} from './schemas';

/** Typed wrappers around `/plugins` (admin only). */
export function createPluginsApi(client: ApiClient) {
  const action = (id: string, name: string, body: unknown): Promise<PluginView> =>
    client.json('POST', `/plugins/${encodeURIComponent(id)}/${name}`, pluginViewSchema, body);

  return {
    list(): Promise<PluginListResponse> {
      return client.json('GET', '/plugins', pluginListResponseSchema);
    },

    rescan(): Promise<PluginListResponse> {
      return client.json('POST', '/plugins/rescan', pluginListResponseSchema, {});
    },

    /** `permissions` must be exactly the set the admin saw; the server checks it again. */
    approve(id: string, permissions: readonly string[]): Promise<PluginView> {
      return action(id, 'approve', { permissions });
    },

    deny(id: string): Promise<PluginView> {
      return action(id, 'deny', {});
    },

    enable(id: string): Promise<PluginView> {
      return action(id, 'enable', {});
    },

    disable(id: string): Promise<PluginView> {
      return action(id, 'disable', {});
    },
  };
}

export type PluginsApi = ReturnType<typeof createPluginsApi>;
