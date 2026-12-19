import { Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module.js';
import { ExecutorModule } from '../executor/executor.module.js';
import { AgentsController } from './agents.controller.js';
import { AgentsService } from './agents.service.js';

@Module({
  imports: [ExecutorModule, AuditModule],
  controllers: [AgentsController],
  providers: [AgentsService],
})
export class AgentsModule {}
