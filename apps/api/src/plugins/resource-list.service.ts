import {
  BadGatewayException,
  GatewayTimeoutException,
  Inject,
  Injectable,
  Logger,
  ServiceUnavailableException,
} from '@nestjs/common';
import { z } from 'zod';
import { CLOCK, type Clock } from '../auth/clock.js';
import { CapabilityRegistryService } from './capability-registry.service.js';
import { ExecutorBroker } from './executor-broker.js';
import { PluginCatalogService } from './plugin-catalog.service.js';
import { PluginInvokeError, PluginSupervisorService } from './plugin-supervisor.service.js';
import { type InvokeActor } from './plugin-actions.service.js';
import {
  MAX_RESOURCE_FIELD_LENGTH,
  type ResourceFilter,
  resourceIdSchema,
} from './rpc/protocol.js';

/** How long one `plugin.resources.list` may take. */
export const LIST_TIMEOUT_MS = 15_000;

export type ResourceItem = Record<string, string | number | boolean | null>;

const scalar = z.union([
  z.string().max(MAX_RESOURCE_FIELD_LENGTH),
  z.number(),
  z.boolean(),
  z.null(),
]);

/** Only `id` and the columns the manifest's table view declares; anything else is rejected. */
function itemSchema(columns: readonly string[]): z.ZodType<ResourceItem> {
  const shape: Record<string, z.ZodType> = {};
  for (const column of columns) shape[column] = scalar.optional();
  shape['id'] = resourceIdSchema;
  return z.object(shape).strict() as unknown as z.ZodType<ResourceItem>;
}

/**
 * Generic, plugin-dependent resource lists (ADR 0003): `GET /api/resources/:kind`.
 * The provider is the running, enabled plugin that declares the kind and holds
 * `resources.read`; without one the list is empty (no 404, so the UI can show
 * "no source"). The plugin runs inside a read-only broker context - it may
 * call fixed read actions of the executor and nothing else. The answer is
 * untrusted: it is checked against the manifest's table columns, scalar values
 * only, length and size limited. Reads are not audited; failures are logged
 * with a fixed code, never with plugin text or values.
 */
@Injectable()
export class ResourceListService {
  private readonly logger = new Logger(ResourceListService.name);

  constructor(
    private readonly registry: CapabilityRegistryService,
    private readonly catalog: PluginCatalogService,
    private readonly supervisor: PluginSupervisorService,
    private readonly broker: ExecutorBroker,
    @Inject(CLOCK) private readonly clock: Clock,
  ) {}

  async list(
    actor: InvokeActor,
    kind: string,
    filter: ResourceFilter = {},
  ): Promise<{ items: ResourceItem[] }> {
    const provider = await this.registry.providerFor(kind);
    if (!provider || !(await this.stillApproved(provider.pluginId))) return { items: [] };

    const context = this.broker.begin({
      pluginId: provider.pluginId,
      actor: { id: actor.id, role: actor.role },
      resourceKind: kind,
      resourceId: '',
      destructive: false,
      confirmed: false,
      deadline: this.clock.now().getTime() + LIST_TIMEOUT_MS,
      mode: 'read-only',
    });
    try {
      const raw = await this.supervisor.listResources(
        provider.pluginId,
        { invokeId: context.invokeId, kind, ...(Object.keys(filter).length ? { filter } : {}) },
        LIST_TIMEOUT_MS,
      );
      const checked = z.array(itemSchema(provider.columns)).safeParse(raw.items);
      if (!checked.success) throw new PluginInvokeError('plugin_error');
      return { items: checked.data };
    } catch (error) {
      const failure = error instanceof PluginInvokeError ? error.kind : 'plugin_error';
      this.logger.warn(`Resource list ${provider.pluginId}/${kind} failed: ${failure}`);
      if (failure === 'plugin_unavailable') {
        throw new ServiceUnavailableException({ statusCode: 503, code: 'plugin_unavailable' });
      }
      if (failure === 'plugin_timeout') {
        throw new GatewayTimeoutException({ statusCode: 504, code: 'plugin_timeout' });
      }
      throw new BadGatewayException({ statusCode: 502, code: 'plugin_error' });
    } finally {
      context.end();
    }
  }

  /** The registry may be a moment behind the catalog; the approval is re-read on every call. */
  private async stillApproved(pluginId: string): Promise<boolean> {
    try {
      const record = await this.catalog.get(pluginId);
      if (record.state !== 'enabled') return false;
      const approved = record.approvedPermissions ?? [];
      if (!approved.includes('resources.read')) return false;
      return (
        !record.requestedPermissions.includes('executor.invoke') ||
        approved.includes('executor.invoke')
      );
    } catch {
      return false;
    }
  }
}
