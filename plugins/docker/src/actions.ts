import { z } from 'zod';
import { DockerExecutorClient, PluginError, parseContainerResource } from './executor.js';
import { ERROR_CODES, type InvokeParams } from './protocol.js';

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
