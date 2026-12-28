import { Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module.js';
import { ExecutorModule } from '../executor/executor.module.js';
import { LogStreamsModule } from '../streams/log-streams.module.js';
import { DockerController } from './docker.controller.js';
import { DockerLogsController } from './docker-logs.controller.js';
import { DockerService } from './docker.service.js';

@Module({
  imports: [ExecutorModule, AuditModule, LogStreamsModule],
  controllers: [DockerController, DockerLogsController],
  providers: [DockerService],
})
export class DockerModule {}
