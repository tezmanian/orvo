import { HttpException, Injectable } from '@nestjs/common';
import {
  type DockerConfirmation,
  type DockerContainerActionResult,
  type DockerContainerDetail,
  type DockerContainerList,
  type DockerHost,
  type DockerHostInfo,
  type DestructiveContainerAction,
  ExecutorActionError,
  ExecutorClient,
  type LogFrame,
  type LogStreamOptions,
} from '../executor/executor.client.js';
import { type AuthenticatedUser } from '../auth/request.js';

/** Fixed text per status for errors that come from the executor; its own messages are never passed on. */
const NOT_FOUND = 'Docker host or container not found';

/**
 * Thin layer over the executor client: passes the session user and role on and
 * turns executor failures into HTTP exceptions with fixed text. Confirmation
 * tokens are only forwarded, never logged or put into messages. This class has
 * no logger on purpose.
 */
@Injectable()
export class DockerService {
  constructor(private readonly executor: ExecutorClient) {}

  listHosts(actor: AuthenticatedUser): Promise<{ hosts: DockerHost[] }> {
    return guard(async () => ({ hosts: await this.executor.listHosts(actor) }));
  }

  hostInfo(actor: AuthenticatedUser, host: string): Promise<DockerHostInfo> {
    return guard(() => this.executor.hostInfo(actor, host));
  }

  listContainers(
    actor: AuthenticatedUser,
    host: string,
    all: boolean,
  ): Promise<DockerContainerList> {
    return guard(() => this.executor.listContainers(actor, host, all));
  }

  inspect(actor: AuthenticatedUser, host: string, id: string): Promise<DockerContainerDetail> {
    return guard(() => this.executor.inspectContainer(actor, host, id));
  }

  requestConfirmation(
    actor: AuthenticatedUser,
    action: DestructiveContainerAction,
    host: string,
    id: string,
  ): Promise<DockerConfirmation> {
    return guard(() => this.executor.requestConfirmation(actor, action, host, id));
  }

  start(actor: AuthenticatedUser, host: string, id: string): Promise<DockerContainerActionResult> {
    return guard(() => this.executor.startContainer(actor, host, id));
  }

  stop(
    actor: AuthenticatedUser,
    host: string,
    id: string,
    token: string,
  ): Promise<DockerContainerActionResult> {
    return guard(() => this.executor.stopContainer(actor, host, id, token));
  }

  restart(
    actor: AuthenticatedUser,
    host: string,
    id: string,
    token: string,
  ): Promise<DockerContainerActionResult> {
    return guard(() => this.executor.restartContainer(actor, host, id, token));
  }
  /**
   * Opens a container log stream. Errors before the first byte become
   * `HttpException`s with fixed text; later errors surface from the generator
   * as `ExecutorActionError`. Log lines are never logged here.
   */
  streamLogs(
    actor: AuthenticatedUser,
    host: string,
    options: LogStreamOptions,
    signal: AbortSignal,
  ): Promise<AsyncGenerator<LogFrame, void>> {
    return guard(() => this.executor.streamContainerLogs(actor, host, options, signal));
  }
}

async function guard<T>(run: () => Promise<T>): Promise<T> {
  try {
    return await run();
  } catch (error) {
    throw toHttp(error);
  }
}

function toHttp(error: unknown): HttpException {
  if (error instanceof HttpException) return error;
  if (error instanceof ExecutorActionError) {
    const message = error.code === 'not_found' ? NOT_FOUND : error.message;
    return new HttpException({ statusCode: error.status, code: error.code, message }, error.status);
  }
  return new HttpException(
    { statusCode: 500, code: 'internal_error', message: 'Internal server error' },
    500,
  );
}
