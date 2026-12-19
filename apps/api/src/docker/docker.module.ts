import { Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module.js';
import { ExecutorModule } from '../executor/executor.module.js';
import { DockerController } from './docker.controller.js';
import { DockerLogsController } from './docker-logs.controller.js';
import { LogStreamLimiter } from './docker-logs.limiter.js';
import { DockerService } from './docker.service.js';

@Module({
  imports: [ExecutorModule, AuditModule],
  controllers: [DockerController, DockerLogsController],
  providers: [DockerService, LogStreamLimiter],
})
export class DockerModule {}
