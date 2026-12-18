import { readFileSync } from 'node:fs';
import { Agent, request } from 'node:https';
import { Inject, Injectable, type OnModuleDestroy } from '@nestjs/common';
import { z } from 'zod';
import { APP_CONFIG } from '../config/config.module.js';
import type { AppConfig } from '../config/config.js';

const REQUEST_TIMEOUT_MS = 5000;
const MAX_RESPONSE_BYTES = 64 * 1024;
/** Largest request body the client sends (the executor accepts 132 KiB). */
export const MAX_REQUEST_BYTES = 128 * 1024;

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

/** Identity the executor authorises the action for; taken from the session, never from a body. */
export interface ExecutorActor {
  id: string;
  role: string;
}

export const CREDENTIAL_TYPES = [
  'proxmox.token',
  'docker.endpoint',
  'unifi.login',
  'tailscale.apikey',
  'kubeconfig',
] as const;

export type CredentialType = (typeof CREDENTIAL_TYPES)[number];

const metadataSchema = z.object({
  id: z.string(),
  type: z.string(),
  name: z.string(),
  created: z.string(),
  updated: z.string(),
});

export type CredentialMetadata = z.infer<typeof metadataSchema>;

const listResultSchema = z.object({ entries: z.array(metadataSchema) });
const deleteResultSchema = z.object({ deleted: z.literal(true) });
const confirmationSchema = z.object({ token: z.string().min(1) });
const errorSchema = z.object({ error: z.object({ code: z.string() }) });

/** Fixed text and HTTP status per executor error code. The executor's own message is never used. */
const ACTION_ERRORS: Record<string, { status: number; message: string }> = {
  invalid_request: { status: 400, message: 'The executor rejected the request' },
  invalid_params: { status: 400, message: 'The executor rejected the credential parameters' },
  unknown_action: { status: 502, message: 'The executor does not support this action' },
  not_found: { status: 404, message: 'Credential not found' },
  forbidden: { status: 403, message: 'The executor denied the action' },
  confirmation_required: { status: 409, message: 'Confirmation required' },
  confirmation_invalid: { status: 409, message: 'Confirmation invalid or expired' },
  upstream_unavailable: { status: 502, message: 'The executor is unavailable' },
  upstream_error: { status: 502, message: 'The executor failed to complete the action' },
  upstream_timeout: { status: 504, message: 'The executor timed out' },
  internal_error: { status: 502, message: 'The executor failed to complete the action' },
};

/**
 * A failed executor action. `message` is fixed text per `code`: neither the
 * executor's message nor any part of the request (which may hold a secret) is
 * ever copied into it.
 */
export class ExecutorActionError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(code: string) {
    const known = ACTION_ERRORS[code] ?? ACTION_ERRORS.upstream_error!;
    super(known.message);
    this.name = 'ExecutorActionError';
    this.code = ACTION_ERRORS[code] ? code : 'upstream_error';
    this.status = known.status;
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

  /** Creates a credential entry; the secret is only sent, never returned. */
  async createCredential(
    actor: ExecutorActor,
    input: { type: CredentialType; name: string; secret: string },
  ): Promise<CredentialMetadata> {
    const result = await this.runAction(actor, 'credentials.entry.create', input.type, {
      name: input.name,
      secret: input.secret,
    });
    return parseResult(metadataSchema, result);
  }

  /** Replaces the secret of an entry. */
  async replaceCredential(
    actor: ExecutorActor,
    id: string,
    secret: string,
  ): Promise<CredentialMetadata> {
    const result = await this.runAction(actor, 'credentials.entry.replace', id, { secret });
    return parseResult(metadataSchema, result);
  }

  /**
   * Deletes an entry. The executor requires a confirmation token (destructive
   * action), so one is requested first; the caller must already have the
   * user's explicit confirmation.
   */
  async deleteCredential(actor: ExecutorActor, id: string): Promise<void> {
    const action = 'credentials.entry.delete';
    const confirmation = parseResult(
      confirmationSchema,
      await this.postJson('/confirmations', {
        user: actor.id,
        role: actor.role,
        action,
        target: id,
      }),
    );
    const result = await this.runAction(actor, action, id, undefined, confirmation.token);
    parseResult(deleteResultSchema, result);
  }

  /** Lists entry metadata (never secrets). */
  async listCredentials(actor: ExecutorActor): Promise<CredentialMetadata[]> {
    const result = await this.runAction(actor, 'credentials.entry.list', 'all');
    return parseResult(listResultSchema, result).entries;
  }

  private async runAction(
    actor: ExecutorActor,
    action: string,
    target: string,
    params?: Record<string, string>,
    confirmationToken?: string,
  ): Promise<unknown> {
    const reply = await this.postJson('/actions', {
      user: actor.id,
      role: actor.role,
      action,
      target,
      ...(params ? { params } : {}),
      ...(confirmationToken ? { confirmationToken } : {}),
    });
    if (typeof reply !== 'object' || reply === null || !('result' in reply)) {
      throw new ExecutorActionError('upstream_error');
    }
    return reply.result;
  }

  /**
   * POST with a JSON body. Private on purpose: only the typed methods above use
   * it. Every failure becomes an `ExecutorActionError` with fixed text.
   */
  private postJson(path: string, body: unknown): Promise<unknown> {
    const payload = Buffer.from(JSON.stringify(body), 'utf8');
    if (payload.length > MAX_REQUEST_BYTES) {
      return Promise.reject(new ExecutorActionError('invalid_params'));
    }
    return new Promise((resolve, reject) => {
      const req = request(
        new URL(path, this.origin),
        {
          method: 'POST',
          agent: this.agent,
          timeout: REQUEST_TIMEOUT_MS,
          headers: { 'Content-Type': 'application/json', 'Content-Length': payload.length },
        },
        (res) => {
          const chunks: Buffer[] = [];
          let size = 0;
          res.on('data', (chunk: Buffer) => {
            size += chunk.length;
            if (size > MAX_RESPONSE_BYTES) {
              req.destroy(new ExecutorActionError('upstream_error'));
              return;
            }
            chunks.push(chunk);
          });
          res.on('end', () => {
            let parsed: unknown;
            try {
              parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
            } catch {
              reject(new ExecutorActionError('upstream_error'));
              return;
            }
            if (res.statusCode === 200) {
              resolve(parsed);
              return;
            }
            const failure = errorSchema.safeParse(parsed);
            reject(new ExecutorActionError(failure.success ? failure.data.error.code : ''));
          });
          res.on('error', () => reject(new ExecutorActionError('upstream_unavailable')));
        },
      );
      req.on('timeout', () => req.destroy(new ExecutorActionError('upstream_timeout')));
      req.on('error', (error) =>
        reject(
          error instanceof ExecutorActionError
            ? error
            : new ExecutorActionError('upstream_unavailable'),
        ),
      );
      req.end(payload);
    });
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

function parseResult<T extends z.ZodType>(schema: T, value: unknown): z.infer<T> {
  const parsed = schema.safeParse(value);
  if (!parsed.success) throw new ExecutorActionError('upstream_error');
  return parsed.data;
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
