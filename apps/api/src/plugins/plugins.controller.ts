import { Body, Controller, Get, HttpCode, Param, Post } from '@nestjs/common';
import { Audit } from '../audit/audit.decorators.js';
import { Roles } from '../auth/decorators.js';
import {
  type PluginDetailView,
  type PluginView,
  approveSchema,
  emptyBodySchema,
  parseInput,
  pluginIdSchema,
  toDetailView,
  toView,
} from './dto.js';
import { PluginCatalogService } from './plugin-catalog.service.js';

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
  constructor(private readonly catalog: PluginCatalogService) {}

  @Get()
  async list(): Promise<{ plugins: PluginView[] }> {
    return { plugins: (await this.catalog.list()).map(toView) };
  }

  @Audit({ action: 'plugin.rescan', targetType: 'plugin' })
  @HttpCode(200)
  @Post('rescan')
  async rescan(@Body() body: unknown): Promise<{ plugins: PluginView[] }> {
    parseInput(emptyBodySchema, body);
    await this.catalog.rescan();
    return { plugins: (await this.catalog.list()).map(toView) };
  }

  @Get(':id')
  async get(@Param('id') id: string): Promise<PluginDetailView> {
    return toDetailView(await this.catalog.get(parseInput(pluginIdSchema, id)));
  }

  @Audit({ action: 'plugin.approve', targetType: 'plugin' })
  @HttpCode(200)
  @Post(':id/approve')
  async approve(@Param('id') id: string, @Body() body: unknown): Promise<PluginDetailView> {
    const input = parseInput(approveSchema, body);
    return toDetailView(
      await this.catalog.approve(parseInput(pluginIdSchema, id), input.permissions),
    );
  }

  @Audit({ action: 'plugin.deny', targetType: 'plugin' })
  @HttpCode(200)
  @Post(':id/deny')
  async deny(@Param('id') id: string, @Body() body: unknown): Promise<PluginDetailView> {
    parseInput(emptyBodySchema, body);
    return toDetailView(await this.catalog.deny(parseInput(pluginIdSchema, id)));
  }

  @Audit({ action: 'plugin.enable', targetType: 'plugin' })
  @HttpCode(200)
  @Post(':id/enable')
  async enable(@Param('id') id: string, @Body() body: unknown): Promise<PluginDetailView> {
    parseInput(emptyBodySchema, body);
    return toDetailView(await this.catalog.enable(parseInput(pluginIdSchema, id)));
  }

  @Audit({ action: 'plugin.disable', targetType: 'plugin' })
  @HttpCode(200)
  @Post(':id/disable')
  async disable(@Param('id') id: string, @Body() body: unknown): Promise<PluginDetailView> {
    parseInput(emptyBodySchema, body);
    return toDetailView(await this.catalog.disable(parseInput(pluginIdSchema, id)));
  }
}
