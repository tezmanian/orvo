import { ApiClient } from './client';
import {
  actionResultSchema,
  confirmationSchema,
  containerDetailSchema,
  containerListSchema,
  dockerHostListSchema,
  type ActionResult,
  type Confirmation,
  type ContainerDetail,
  type ContainerList,
} from './schemas';

/** Same patterns as the API (apps/api/src/docker/dto.ts). */
export const HOST_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
export const CONTAINER_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.-]*$/;
export const LOG_TAIL_MAX = 5000;
export const LOG_SINCE_MAX = 4102444800;

/** A host name or container id that does not match the API's rules; nothing was sent. */
export class InvalidDockerTargetError extends Error {
  constructor() {
    super('Invalid Docker host or container id');
    this.name = 'InvalidDockerTargetError';
  }
}

function hostPath(host: string): string {
  if (!HOST_PATTERN.test(host)) throw new InvalidDockerTargetError();
  return `/docker/hosts/${encodeURIComponent(host)}`;
}

function containerPath(host: string, id: string): string {
  if (id.length > 128 || !CONTAINER_ID_PATTERN.test(id)) throw new InvalidDockerTargetError();
  return `${hostPath(host)}/containers/${encodeURIComponent(id)}`;
}

export interface LogsOptions {
  tail?: number;
  follow?: boolean;
  /** Unix seconds. */
  since?: number;
}

/**
 * Narrow, typed wrappers around the Docker routes of the API. There is no
 * generic path or action pass-through: every method builds one fixed route.
 * Confirmation tokens only ever travel in a request body, never in a URL.
 */
export function createDockerApi(client: ApiClient) {
  return {
    async listHosts(): Promise<string[]> {
      const { hosts } = await client.json('GET', '/docker/hosts', dockerHostListSchema);
      return hosts.map((host) => host.name);
    },

    async listContainers(host: string, all = false): Promise<ContainerList> {
      return client.json(
        'GET',
        `${hostPath(host)}/containers${all ? '?all=true' : ''}`,
        containerListSchema,
      );
    },

    async inspect(host: string, id: string): Promise<ContainerDetail> {
      return client.json('GET', containerPath(host, id), containerDetailSchema);
    },

    async requestConfirmation(
      host: string,
      id: string,
      action: 'stop' | 'restart',
    ): Promise<Confirmation> {
      return client.json('POST', `${containerPath(host, id)}/confirmations`, confirmationSchema, {
        action,
      });
    },

    async start(host: string, id: string): Promise<ActionResult> {
      return client.json('POST', `${containerPath(host, id)}/start`, actionResultSchema);
    },

    async stop(host: string, id: string, confirmationToken: string): Promise<ActionResult> {
      return client.json('POST', `${containerPath(host, id)}/stop`, actionResultSchema, {
        confirmationToken,
      });
    },

    async restart(host: string, id: string, confirmationToken: string): Promise<ActionResult> {
      return client.json('POST', `${containerPath(host, id)}/restart`, actionResultSchema, {
        confirmationToken,
      });
    },

    /** Same-origin URL for `EventSource` (the session cookie authenticates it). */
    logsUrl(host: string, id: string, options: LogsOptions = {}): string {
      const params = new URLSearchParams();
      const tail = options.tail ?? 100;
      if (!Number.isInteger(tail) || tail < 0 || tail > LOG_TAIL_MAX) {
        throw new InvalidDockerTargetError();
      }
      params.set('tail', String(tail));
      params.set('follow', options.follow ? 'true' : 'false');
      if (options.since !== undefined) {
        if (
          !Number.isInteger(options.since) ||
          options.since < 0 ||
          options.since > LOG_SINCE_MAX
        ) {
          throw new InvalidDockerTargetError();
        }
        params.set('since', String(options.since));
      }
      return `${client.baseUrl}${containerPath(host, id)}/logs?${params.toString()}`;
    },
  };
}

export type DockerApi = ReturnType<typeof createDockerApi>;
