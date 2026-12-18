import { Module } from '@nestjs/common';
import { ExecutorClient } from './executor.client.js';

@Module({
  providers: [ExecutorClient],
  exports: [ExecutorClient],
})
export class ExecutorModule {}
