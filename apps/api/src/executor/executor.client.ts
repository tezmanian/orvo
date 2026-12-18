import { readFileSync } from 'node:fs';
import { Agent, request } from 'node:https';
import { Inject, Injectable, type OnModuleDestroy } from '@nestjs/common';
import { z } from 'zod';
import { APP_CONFIG } from '../config/config.module.js';
import type { AppConfig } from '../config/config.js';

const REQUEST_TIMEOUT_MS = 5000;
const MAX_RESPONSE_BYTES = 64 * 1024;

const healthSchema = z.object({
  status: z.string(),
  service: z.string(),
  version: z.string(),
});

export type ExecutorHealth = z.infer<typeof healthSchema>;

export class ExecutorClientError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ExecutorClientError';
  }
}

/**
 * Talks to the executor over mutual TLS (ADR 0002): the API authenticates with
 * a client certificate issued by the executor's local CA and trusts only that
 * CA. There is deliberately no generic request method - every executor action
 * gets its own narrow, typed method (AGENTS.md: no arbitrary HTTP requests).
 *
 * The certificates are read once at startup; after `executor rotate-client`
 * the API has to be restarted to pick up the new certificate.
 */
@Injectable()
export class ExecutorClient implements OnModuleDestroy {
  private readonly agent: Agent;
  private readonly origin: URL;

  constructor(@Inject(APP_CONFIG) config: AppConfig) {
    this.origin = new URL(config.executorUrl);
    if (this.origin.protocol !== 'https:') {
      throw new ExecutorClientError('ORVO_EXECUTOR_URL must use https://');
    }
    // Only paths and error codes end up in messages, never file contents.
    const cert = readPem('ORVO_EXECUTOR_CLIENT_CERT', config.executorClientCert);
    const key = readPem('ORVO_EXECUTOR_CLIENT_KEY', config.executorClientKey);
    const ca = readPem('ORVO_EXECUTOR_CA_CERT', config.executorCaCert);
    this.agent = new Agent({
      cert,
      key,
      ca,
      minVersion: 'TLSv1.3',
      rejectUnauthorized: true,
      keepAlive: true,
    });
  }

  onModuleDestroy(): void {
    this.agent.destroy();
  }

  /** `GET /health` on the executor. */
  async health(): Promise<ExecutorHealth> {
    return healthSchema.parse(await this.getJson('/health'));
  }

  private getJson(path: string): Promise<unknown> {
    return new Promise((resolve, reject) => {
      const req = request(
        new URL(path, this.origin),
        { method: 'GET', agent: this.agent, timeout: REQUEST_TIMEOUT_MS },
        (res) => {
          const chunks: Buffer[] = [];
          let size = 0;
          res.on('data', (chunk: Buffer) => {
            size += chunk.length;
            if (size > MAX_RESPONSE_BYTES) {
              req.destroy(new ExecutorClientError('executor response too large'));
              return;
            }
            chunks.push(chunk);
          });
          res.on('end', () => {
            if (res.statusCode !== 200) {
              reject(new ExecutorClientError(`executor answered with HTTP ${res.statusCode}`));
              return;
            }
            try {
              resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
            } catch {
              reject(new ExecutorClientError('executor sent invalid JSON'));
            }
          });
        },
      );
      req.on('timeout', () => req.destroy(new ExecutorClientError('executor request timed out')));
      req.on('error', (error) => reject(error));
      req.end();
    });
  }
}

function readPem(variable: string, path: string): Buffer {
  try {
    return readFileSync(path);
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code ?? 'unknown error';
    throw new ExecutorClientError(
      `Cannot read ${path} (${variable}): ${code}. Create the executor PKI first: executor init -export-dir <dir>`,
    );
  }
}
