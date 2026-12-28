import { z } from 'zod';
import { DockerExecutorClient, PluginError, parseContainerResource } from './executor.js';
import { ERROR_CODES, type InvokeParams, type ListParams } from './protocol.js';

export const DOCKER_CONTAINER_KIND = 'docker.container';

const emptyInput = z.object({}).strict();

/** Result of `plugin.invoke`: `{ data: { id, action, state } }`. */
export interface ActionResult {
  data: { id: string; action: string; state: string };
}

/**
 * Handles `plugin.invoke` for start, stop and restart. Everything else is
 * rejected before any executor call. The broker re-checks scope and
 * confirmation; the plugin never sees a confirmation token.
 */
export async function handleInvoke(
  client: DockerExecutorClient,
  params: InvokeParams,
): Promise<ActionResult> {
  if (params.resourceKind !== DOCKER_CONTAINER_KIND) {
    throw new PluginError(ERROR_CODES.INVALID_PARAMS, 'Unsupported resource kind');
  }
  if (!emptyInput.safeParse(params.input).success) {
    throw new PluginError(ERROR_CODES.INVALID_PARAMS, 'Invalid input');
  }
  const { host, container } = parseContainerResource(params.resourceId);
  let result;
  switch (params.action) {
    case 'start':
      result = await client.startContainer(params.invokeId, host, container);
      break;
    case 'stop':
      result = await client.stopContainer(params.invokeId, host, container);
      break;
    case 'restart':
      result = await client.restartContainer(params.invokeId, host, container);
      break;
    default:
      throw new PluginError(ERROR_CODES.METHOD_NOT_FOUND, 'Unknown action');
  }
  return { data: { id: result.id, action: result.action, state: result.state } };
}

/** One row of the container table; field names are the manifest's table columns. */
export interface ContainerRow {
  id: string;
  name: string;
  image: string;
  state: string;
  status: string;
}

/**
 * Handles `plugin.resources.list` for containers. Needs `filter.host` (the
 * executor lists per host); without it the list is empty. Only the read-only
 * `docker.container.list` is called. `docker.host` has no list source here.
 */
export async function handleList(
  client: DockerExecutorClient,
  params: ListParams,
): Promise<{ items: ContainerRow[] }> {
  if (params.kind !== DOCKER_CONTAINER_KIND) {
    throw new PluginError(ERROR_CODES.INVALID_PARAMS, 'Unsupported resource kind');
  }
  const host = params.filter?.host;
  if (host === undefined) return { items: [] };
  const { containers } = await client.listContainers(
    params.invokeId,
    host,
    params.filter?.all ?? false,
  );
  return {
    items: containers.map((c) => ({
      id: `${host}:${c.id}`,
      name: c.name,
      image: c.image,
      state: c.state,
      status: c.status,
    })),
  };
}
