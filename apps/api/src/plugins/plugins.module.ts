import { Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module.js';
import { AuthModule } from '../auth/auth.module.js';
import { CLOCK, systemClock } from '../auth/clock.js';
import { DbModule } from '../db/db.module.js';
import { PluginCatalogService } from './plugin-catalog.service.js';
import { ChildProcessSpawner, PLUGIN_SPAWNER } from './plugin-process.js';
import {
  DEFAULT_SUPERVISOR_CONFIG,
  PluginSupervisorService,
  SUPERVISOR_CONFIG,
} from './plugin-supervisor.service.js';
import { PluginsController } from './plugins.controller.js';
import { SCHEDULER, systemScheduler } from './scheduler.js';

/**
 * Plugin catalog, manifest validation and admin approval plus the process
 * supervisor (ADR 0003). Approved and enabled plugins run as own processes.
 */
@Module({
  imports: [DbModule, AuthModule, AuditModule],
  controllers: [PluginsController],
  providers: [
    { provide: CLOCK, useValue: systemClock },
    { provide: SCHEDULER, useValue: systemScheduler },
    { provide: PLUGIN_SPAWNER, useValue: new ChildProcessSpawner() },
    { provide: SUPERVISOR_CONFIG, useValue: DEFAULT_SUPERVISOR_CONFIG },
    PluginCatalogService,
    PluginSupervisorService,
  ],
  exports: [PluginCatalogService, PluginSupervisorService],
})
export class PluginsModule {}
