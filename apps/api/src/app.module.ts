import { type DynamicModule, Module } from '@nestjs/common';
import { type AppConfig } from './config/config.js';
import { ConfigModule } from './config/config.module.js';
import { ExecutorModule } from './executor/executor.module.js';
import { AgentsModule } from './agents/agents.module.js';
import { CredentialsModule } from './credentials/credentials.module.js';
import { DockerModule } from './docker/docker.module.js';
import { DbModule } from './db/db.module.js';
import { AuditModule } from './audit/audit.module.js';
import { AuthModule } from './auth/auth.module.js';
import { PluginsModule } from './plugins/plugins.module.js';
import { HealthController } from './health/health.controller.js';

@Module({})
export class AppModule {
  static forRoot(config: AppConfig): DynamicModule {
    return {
      module: AppModule,
      imports: [
        ConfigModule.forRoot(config),
        DbModule,
        AuthModule,
        AuditModule,
        ExecutorModule,
        CredentialsModule,
        AgentsModule,
        DockerModule,
        PluginsModule,
      ],
      controllers: [HealthController],
    };
  }
}
