import { Module } from '@nestjs/common';
import { ExecutorModule } from '../executor/executor.module.js';
import { DockerController } from './docker.controller.js';
import { DockerService } from './docker.service.js';

@Module({
  imports: [ExecutorModule],
  controllers: [DockerController],
  providers: [DockerService],
})
export class DockerModule {}
