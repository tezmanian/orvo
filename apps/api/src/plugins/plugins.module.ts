import { Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module.js';
import { AuthModule } from '../auth/auth.module.js';
import { CLOCK, systemClock } from '../auth/clock.js';
import { DbModule } from '../db/db.module.js';
import { LogStreamsModule } from '../streams/log-streams.module.js';
import { ExecutorModule } from '../executor/executor.module.js';
import { CapabilityRegistryService } from './capability-registry.service.js';
import { ExecutorBroker } from './executor-broker.js';
import { PluginActionsService } from './plugin-actions.service.js';
import { PluginCatalogService } from './plugin-catalog.service.js';
import { ChildProcessSpawner, PLUGIN_SPAWNER } from './plugin-process.js';
import {
  DEFAULT_SUPERVISOR_CONFIG,
  PluginSupervisorService,
  SUPERVISOR_CONFIG,
} from './plugin-supervisor.service.js';
import {
  PluginRegistryController,
  PluginsController,
  ResourceActionsController,
} from './plugins.controller.js';
import { ResourceLogsController } from './resource-logs.controller.js';
import { ResourceListService } from './resource-list.service.js';
import { SCHEDULER, systemScheduler } from './scheduler.js';

/**
 * Plugin catalog, manifest validation and admin approval plus the process
 * supervisor (ADR 0003). Approved and enabled plugins run as own processes; the
 * capability registry resolves their actions and the actions service invokes them.
 */
@Module({
  imports: [DbModule, AuthModule, AuditModule, ExecutorModule, LogStreamsModule],
  controllers: [
    PluginsController,
    PluginRegistryController,
    ResourceActionsController,
    ResourceLogsController,
  ],
  providers: [
    { provide: CLOCK, useValue: systemClock },
    { provide: SCHEDULER, useValue: systemScheduler },
    { provide: PLUGIN_SPAWNER, useValue: new ChildProcessSpawner() },
    { provide: SUPERVISOR_CONFIG, useValue: DEFAULT_SUPERVISOR_CONFIG },
    PluginCatalogService,
    PluginSupervisorService,
    CapabilityRegistryService,
    ExecutorBroker,
    PluginActionsService,
    ResourceListService,
  ],
  exports: [
    PluginCatalogService,
    PluginSupervisorService,
    CapabilityRegistryService,
    PluginActionsService,
    ExecutorBroker,
  ],
})
export class PluginsModule {}
