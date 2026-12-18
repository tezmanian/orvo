import { Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module.js';
import { AuthModule } from '../auth/auth.module.js';
import { CLOCK, systemClock } from '../auth/clock.js';
import { DbModule } from '../db/db.module.js';
import { PluginCatalogService } from './plugin-catalog.service.js';
import { PluginsController } from './plugins.controller.js';

/** Plugin catalog, manifest validation and admin approval (ADR 0003). Starts no processes. */
@Module({
  imports: [DbModule, AuthModule, AuditModule],
  controllers: [PluginsController],
  providers: [{ provide: CLOCK, useValue: systemClock }, PluginCatalogService],
  exports: [PluginCatalogService],
})
export class PluginsModule {}
