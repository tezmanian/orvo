import { Module } from '@nestjs/common';
import { LogStreamLimiter } from './log-stream-limiter.js';

/**
 * One shared {@link LogStreamLimiter} (module singleton): the legacy Docker
 * route and the generic resource route count against the same limits.
 */
@Module({ providers: [LogStreamLimiter], exports: [LogStreamLimiter] })
export class LogStreamsModule {}
