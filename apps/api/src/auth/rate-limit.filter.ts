import { type ArgumentsHost, Catch, type ExceptionFilter } from '@nestjs/common';
import { RateLimitedException } from './errors.js';

interface ResponseLike {
  setHeader(name: string, value: string): unknown;
  status(code: number): { json(body: unknown): unknown };
}

/** Answers 429 with a `Retry-After` header. */
@Catch(RateLimitedException)
export class RateLimitFilter implements ExceptionFilter<RateLimitedException> {
  catch(exception: RateLimitedException, host: ArgumentsHost): void {
    const response = host.switchToHttp().getResponse<ResponseLike>();
    response.setHeader('Retry-After', String(exception.retryAfterSeconds));
    response.status(429).json(exception.getResponse());
  }
}
