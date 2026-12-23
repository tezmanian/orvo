import {
  Body,
  Controller,
  Get,
  HttpCode,
  Param,
  Post,
  Query,
  Req,
  UnauthorizedException,
} from '@nestjs/common';
import { type PluginRecord } from '../db/repositories/types.js';
import { Audit, SkipAudit } from '../audit/audit.decorators.js';
import { Roles } from '../auth/decorators.js';
import { type AuthRequest } from '../auth/request.js';
import {
  type ActionView,
  type PluginDetailView,
  type PluginRegistryView,
  type PluginView,
  actionIdSchema,
  approveSchema,
  emptyBodySchema,
  parseInput,
  pluginIdSchema,
  resourceListQuerySchema,
  resourceIdParamSchema,
  resourceKindSchema,
  toDetailView,
  toView,
} from './dto.js';
import { CapabilityRegistryService } from './capability-registry.service.js';
import { PluginActionsService, type InvokeActor } from './plugin-actions.service.js';
import { PluginCatalogService } from './plugin-catalog.service.js';
import { PluginSupervisorService } from './plugin-supervisor.service.js';
import { type ResourceItem, ResourceListService } from './resource-list.service.js';

/**
 * Admin-only plugin catalog and approval (ADR 0003). The plugin directory is
 * never an input here: ids refer to rows the scan of the configured base
 * directory created. State changes are audited by the global interceptor
 * (`plugin.<action>`, target = plugin id); scan-driven changes are audited by
 * the catalog service.
 */
@Controller('plugins')
@Roles('admin')
export class PluginsController {
  constructor(
    private readonly catalog: PluginCatalogService,
    private readonly supervisor: PluginSupervisorService,
  ) {}

  private views(records: PluginRecord[]): PluginView[] {
    return records.map((r) => toView(r, this.supervisor.status(r.id)));
  }

  private detail(record: PluginRecord): PluginDetailView {
    return toDetailView(record, this.supervisor.status(record.id));
  }

  @Get()
  async list(): Promise<{ plugins: PluginView[] }> {
    return { plugins: this.views(await this.catalog.list()) };
  }

  @Audit({ action: 'plugin.rescan', targetType: 'plugin' })
  @HttpCode(200)
  @Post('rescan')
  async rescan(@Body() body: unknown): Promise<{ plugins: PluginView[] }> {
    parseInput(emptyBodySchema, body);
    await this.catalog.rescan();
    return { plugins: this.views(await this.catalog.list()) };
  }

  @Get(':id')
  async get(@Param('id') id: string): Promise<PluginDetailView> {
    return this.detail(await this.catalog.get(parseInput(pluginIdSchema, id)));
  }

  @Audit({ action: 'plugin.approve', targetType: 'plugin' })
  @HttpCode(200)
  @Post(':id/approve')
  async approve(@Param('id') id: string, @Body() body: unknown): Promise<PluginDetailView> {
    const input = parseInput(approveSchema, body);
    return this.detail(
      await this.catalog.approve(parseInput(pluginIdSchema, id), input.permissions),
    );
  }

  @Audit({ action: 'plugin.deny', targetType: 'plugin' })
  @HttpCode(200)
  @Post(':id/deny')
  async deny(@Param('id') id: string, @Body() body: unknown): Promise<PluginDetailView> {
    parseInput(emptyBodySchema, body);
    return this.detail(await this.catalog.deny(parseInput(pluginIdSchema, id)));
  }

  @Audit({ action: 'plugin.enable', targetType: 'plugin' })
  @HttpCode(200)
  @Post(':id/enable')
  async enable(@Param('id') id: string, @Body() body: unknown): Promise<PluginDetailView> {
    parseInput(emptyBodySchema, body);
    return this.detail(await this.catalog.enable(parseInput(pluginIdSchema, id)));
  }

  @Audit({ action: 'plugin.disable', targetType: 'plugin' })
  @HttpCode(200)
  @Post(':id/disable')
  async disable(@Param('id') id: string, @Body() body: unknown): Promise<PluginDetailView> {
    parseInput(emptyBodySchema, body);
    return this.detail(await this.catalog.disable(parseInput(pluginIdSchema, id)));
  }
}

/** The acting user comes from the session, never from the request body. */
function actorOf(request: AuthRequest): InvokeActor {
  if (!request.user) throw new UnauthorizedException();
  return { id: request.user.id, role: request.user.role };
}

/**
 * What the UI may know about plugins: enabled plugins with their live status
 * and navigation entries. Readable by every signed-in `viewer`; the admin
 * catalog (`/api/plugins`, paths, errors, manifests) stays admin-only.
 */
@Controller('plugin-registry')
@Roles('viewer')
export class PluginRegistryController {
  constructor(private readonly registry: CapabilityRegistryService) {}

  @Get('plugins')
  async plugins(): Promise<{ plugins: PluginRegistryView[] }> {
    const entries = await this.registry.listPlugins();
    return {
      plugins: entries.map(({ plugin, runtime }) => ({
        id: plugin.id,
        name: plugin.name,
        version: plugin.version,
        runtime: runtime.status,
        navigation: plugin.navigation,
      })),
    };
  }
}

/**
 * Actions per resource and their invocation. There is deliberately no route
 * that takes a command or a URL: an action is an id from a plugin manifest and
 * its input is validated against that action's schema.
 */
@Controller('resources')
@Roles('viewer')
export class ResourceActionsController {
  constructor(
    private readonly actions: PluginActionsService,
    private readonly resources: ResourceListService,
  ) {}

  /**
   * Items of a resource kind from the plugin that provides it; an empty list
   * if there is none. `:kind` is a single segment, so this route never shadows
   * `:kind/:id/actions`.
   */
  @SkipAudit('read-only list; nothing changes')
  @Get(':kind')
  items(
    @Req() request: AuthRequest,
    @Param('kind') kind: string,
    @Query() query: unknown,
  ): Promise<{ items: ResourceItem[] }> {
    return this.resources.list(
      actorOf(request),
      parseInput(resourceKindSchema, kind),
      parseInput(resourceListQuerySchema, query),
    );
  }

  @Get(':kind/:id/actions')
  async list(
    @Param('kind') kind: string,
    @Param('id') id: string,
  ): Promise<{ actions: ActionView[] }> {
    return {
      actions: await this.actions.actionsFor(
        parseInput(resourceKindSchema, kind),
        parseInput(resourceIdParamSchema, id),
      ),
    };
  }

  @Roles('operator')
  @SkipAudit(
    'PluginActionsService writes one plugin.action_invoke entry per call, including rejections; the interceptor would duplicate it and could not see the result',
  )
  @HttpCode(200)
  @Post(':kind/:id/actions/:action')
  invoke(
    @Req() request: AuthRequest,
    @Param('kind') kind: string,
    @Param('id') id: string,
    @Param('action') action: string,
    @Body() body: unknown,
  ): Promise<{ data: Record<string, unknown> | null }> {
    return this.actions.invoke(
      actorOf(request),
      parseInput(resourceKindSchema, kind),
      parseInput(resourceIdParamSchema, id),
      parseInput(actionIdSchema, action),
      body,
    );
  }
}
