import 'reflect-metadata';
import { Logger } from '@nestjs/common';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ExecutorActionError } from '../executor/executor.client.js';
import {
  MAX_EXECUTOR_CALLS_PER_INVOKE,
  parseKubernetesPodResource,
  parseKubernetesWorkloadResource,
  type InvokeContext,
} from './executor-broker.js';
import {
  dockerManifest,
  kubernetesManifest,
  PluginStack,
  proxmoxManifest,
  unifiManifest,
} from './test-support.js';

let s: PluginStack;
const actor = { id: 'u-op', role: 'operator' };
const RES = 'prod:shop/deployment/web';
const POD = 'prod:shop/pod/web-1';
const OWN = { namespace: 'shop', kind: 'deployment', name: 'web' };
/** Unique token returned by the mocked executor; it must never leave the core. */
const SENTINEL = 'SENTINEL-k8s-token-4d1f';

beforeEach(async () => {
  s = await new PluginStack().start({
    kubernetes: kubernetesManifest(),
    docker: dockerManifest(),
    unifi: unifiManifest(),
    proxmox: proxmoxManifest(),
  });
  for (const id of ['kubernetes', 'docker', 'unifi', 'proxmox']) await s.enable(id);
  for (const name of [
    'requestKubernetesRestartConfirmation',
    'requestKubernetesScaleConfirmation',
    'requestConfirmation',
    'requestUnifiRestartConfirmation',
    'requestProxmoxPowerConfirmation',
  ] as const) {
    s.executor[name].mockResolvedValue({ token: SENTINEL, expiresAt: 'later' });
  }
});
afterEach(() => {
  vi.restoreAllMocks();
  return s.stop();
});

const context = (over: Partial<InvokeContext> = {}): InvokeContext => ({
  pluginId: 'kubernetes',
  actor,
  resourceKind: 'kubernetes.workload',
  resourceId: RES,
  destructive: false,
  confirmed: false,
  deadline: s.time.now().getTime() + 30_000,
  ...over,
});
const confirmedCtx = (over: Partial<InvokeContext> = {}) =>
  context({ destructive: true, confirmed: true, ...over });

const call = (invokeId: string, action: string, args: object = {}, host = 'prod') => ({
  invokeId,
  action,
  host,
  args,
});

async function code(promise: Promise<unknown>): Promise<{ code: number; message: string }> {
  try {
    await promise;
  } catch (error) {
    return error as { code: number; message: string };
  }
  throw new Error('expected a rejection');
}

const handle = (params: unknown, plugin = 'kubernetes') =>
  s.broker.handle(plugin, 'core.executor.invoke', params);
const executorCalls = (): number =>
  Object.values(s.executor).reduce((n, fn) => n + fn.mock.calls.length, 0);

describe('Kubernetes resource ids', () => {
  it('splits workload ids', () => {
    expect(parseKubernetesWorkloadResource(RES)).toEqual({
      cluster: 'prod',
      namespace: 'shop',
      kind: 'deployment',
      name: 'web',
    });
    expect(parseKubernetesWorkloadResource('c_1.x:ns-1/daemonset/a.b-c')).toMatchObject({
      kind: 'daemonset',
    });
  });

  it('splits pod ids', () => {
    expect(parseKubernetesPodResource(POD)).toEqual({
      cluster: 'prod',
      namespace: 'shop',
      name: 'web-1',
    });
  });

  it('rejects malformed ids and mixes of the two kinds', () => {
    for (const bad of [
      'prod',
      'prod:shop',
      'prod:shop/deployment',
      'prod:shop/deployment/web/x',
      'prod:shop/job/web',
      'prod:shop/pod/web',
      ':shop/deployment/web',
      'Prod:shop/deployment/web',
      'prod:Shop/deployment/web',
      'prod:shop//web',
      'prod:shop/deployment/-web',
      'prod:shop/deployment/we..b',
      'prod:a:b/deployment/web',
      `prod:${'n'.repeat(64)}/deployment/web`,
      `prod:shop/deployment/${'a'.repeat(254)}`,
    ]) {
      expect(parseKubernetesWorkloadResource(bad), bad).toBeUndefined();
    }
    expect(parseKubernetesWorkloadResource(POD)).toBeUndefined();
    expect(parseKubernetesPodResource(RES)).toBeUndefined();
    expect(parseKubernetesPodResource('prod:shop/pod/')).toBeUndefined();
  });
});

describe('allowed Kubernetes calls', () => {
  it('maps lists to the executor client; reads are not audited', async () => {
    const { invokeId } = s.broker.begin(context());
    await handle(call(invokeId, 'k8s.cluster.list'));
    await handle(call(invokeId, 'k8s.namespace.list'));
    await handle(call(invokeId, 'k8s.workload.list', { namespace: 'shop', kind: 'statefulset' }));
    await handle(call(invokeId, 'k8s.pod.list', { namespace: 'shop' }));
    expect(s.executor.listKubernetesClusters).toHaveBeenCalledWith(actor);
    expect(s.executor.listKubernetesNamespaces).toHaveBeenCalledWith(actor, 'prod');
    expect(s.executor.listKubernetesWorkloads).toHaveBeenCalledWith(
      actor,
      'prod',
      'shop',
      'statefulset',
    );
    expect(s.executor.listKubernetesPods).toHaveBeenCalledWith(actor, 'prod', 'shop');
    expect(await s.auditLog('plugin.executor_invoke')).toEqual([]);
  });

  it('a pod resource may list inside its cluster and namespace', async () => {
    const { invokeId } = s.broker.begin(
      context({ resourceKind: 'kubernetes.pod', resourceId: POD }),
    );
    await handle(call(invokeId, 'k8s.namespace.list'));
    await handle(call(invokeId, 'k8s.pod.list', { namespace: 'shop' }));
    await handle(call(invokeId, 'k8s.workload.list', { namespace: 'shop', kind: 'deployment' }));
    expect(executorCalls()).toBe(3);
  });

  it('restarts the own workload; token and action carry identical params', async () => {
    const warn = vi.spyOn(Logger.prototype, 'warn');
    const { invokeId } = s.broker.begin(confirmedCtx());
    const result = await handle(call(invokeId, 'k8s.workload.restart', OWN));
    expect(s.executor.requestKubernetesRestartConfirmation).toHaveBeenCalledWith(
      actor,
      'prod',
      'shop',
      'deployment',
      'web',
    );
    expect(s.executor.restartKubernetesWorkload).toHaveBeenCalledWith(
      actor,
      'prod',
      'shop',
      'deployment',
      'web',
      SENTINEL,
    );
    expect(s.executor.requestKubernetesRestartConfirmation.mock.calls[0]!.slice(1)).toEqual(
      s.executor.restartKubernetesWorkload.mock.calls[0]!.slice(1, 5),
    );
    expect(JSON.stringify(result)).not.toContain(SENTINEL);
    expect(JSON.stringify(warn.mock.calls)).not.toContain(SENTINEL);
    expect(await s.auditLog('plugin.executor_invoke')).toEqual([
      expect.objectContaining({
        actor: 'u-op',
        outcome: 'success',
        details: {
          executorAction: 'k8s.workload.restart',
          host: 'prod',
          cluster: 'prod',
          namespace: 'shop',
          kind: 'deployment',
          name: 'web',
          resourceKind: 'kubernetes.workload',
          resourceId: RES,
        },
      }),
    ]);
    expect(JSON.stringify(await s.auditLog('plugin.'))).not.toContain(SENTINEL);
  });

  it('scales the own workload; replicas is a number in token request and action', async () => {
    const { invokeId } = s.broker.begin(confirmedCtx());
    for (const replicas of [0, 50]) {
      s.executor.scaleKubernetesWorkload.mockClear();
      s.executor.requestKubernetesScaleConfirmation.mockClear();
      const result = await handle(call(invokeId, 'k8s.workload.scale', { ...OWN, replicas }));
      expect(JSON.stringify(result)).not.toContain(SENTINEL);
      const tokenArgs = s.executor.requestKubernetesScaleConfirmation.mock.calls[0]!;
      const actionArgs = s.executor.scaleKubernetesWorkload.mock.calls[0]!;
      expect(tokenArgs).toEqual([actor, 'prod', 'shop', 'deployment', 'web', replicas]);
      expect(actionArgs).toEqual([actor, 'prod', 'shop', 'deployment', 'web', replicas, SENTINEL]);
      expect(typeof tokenArgs[5]).toBe('number');
    }
    const audited = await s.auditLog('plugin.executor_invoke');
    expect(
      audited.sort(
        (a, b) =>
          (a.details as { replicas: number }).replicas -
          (b.details as { replicas: number }).replicas,
      ),
    ).toMatchObject([
      { details: { executorAction: 'k8s.workload.scale', cluster: 'prod', replicas: 0 } },
      { details: { replicas: 50, namespace: 'shop', kind: 'deployment', name: 'web' } },
    ]);
  });
});

describe('Kubernetes refusals (permission_denied, audited, executor untouched)', () => {
  async function expectDenied(params: unknown, reason: string, ctx = context()): Promise<void> {
    const { invokeId } = s.broker.begin(ctx);
    (params as { invokeId: string }).invokeId = invokeId;
    const before = executorCalls();
    const count = async () =>
      (await s.auditLog('plugin.executor_invoke')).filter(
        (e) =>
          e.outcome === 'failure' &&
          (e.details as { reason?: string }).reason === reason &&
          (e.details as { denied?: boolean }).denied === true,
      ).length;
    const entries = await count();
    expect(await code(handle(params))).toMatchObject({
      code: -32001,
      message: 'permission_denied',
    });
    expect(executorCalls()).toBe(before);
    expect(await count()).toBe(entries + 1);
  }

  it('another cluster', async () => {
    await expectDenied(call('x', 'k8s.cluster.list', {}, 'other'), 'out_of_scope');
    await expectDenied(call('x', 'k8s.namespace.list', {}, 'other'), 'out_of_scope');
    await expectDenied(call('x', 'k8s.pod.list', { namespace: 'shop' }, 'other'), 'out_of_scope');
    await expectDenied(
      call('x', 'k8s.workload.restart', OWN, 'other'),
      'out_of_scope',
      confirmedCtx(),
    );
  });

  it('another namespace for lists', async () => {
    await expectDenied(call('x', 'k8s.pod.list', { namespace: 'kube-system' }), 'out_of_scope');
    await expectDenied(
      call('x', 'k8s.workload.list', { namespace: 'kube-system', kind: 'deployment' }),
      'out_of_scope',
    );
  });

  it('another namespace, kind or name for writes', async () => {
    for (const args of [
      { ...OWN, namespace: 'other' },
      { ...OWN, kind: 'statefulset' },
      { ...OWN, name: 'api' },
    ]) {
      await expectDenied(call('x', 'k8s.workload.restart', args), 'out_of_scope', confirmedCtx());
      await expectDenied(
        call('x', 'k8s.workload.scale', { ...args, replicas: 2 }),
        'out_of_scope',
        confirmedCtx(),
      );
    }
  });

  it('missing or surplus fields are invalid_args; nothing is guessed', async () => {
    await expectDenied(call('x', 'k8s.pod.list', {}), 'invalid_args');
    await expectDenied(call('x', 'k8s.workload.list', { namespace: 'shop' }), 'invalid_args');
    await expectDenied(call('x', 'k8s.workload.list', { kind: 'deployment' }), 'invalid_args');
    await expectDenied(call('x', 'k8s.namespace.list', { namespace: 'shop' }), 'invalid_args');
    await expectDenied(call('x', 'k8s.cluster.list', { name: 'x' }), 'invalid_args');
    await expectDenied(
      call('x', 'k8s.pod.list', { namespace: 'shop', name: 'web-1' }),
      'invalid_args',
    );
    await expectDenied(
      call('x', 'k8s.workload.restart', { namespace: 'shop', kind: 'deployment' }),
      'invalid_args',
      confirmedCtx(),
    );
    await expectDenied(
      call('x', 'k8s.workload.restart', { ...OWN, replicas: 1 }),
      'invalid_args',
      confirmedCtx(),
    );
    await expectDenied(call('x', 'k8s.workload.scale', OWN), 'invalid_args', confirmedCtx());
  });

  it('replicas outside 0..50', async () => {
    for (const replicas of [-1, 51, 1000]) {
      await expectDenied(
        call('x', 'k8s.workload.scale', { ...OWN, replicas }),
        'invalid_args',
        confirmedCtx(),
      );
    }
  });

  it('scaling a DaemonSet', async () => {
    const ds = 'prod:shop/daemonset/agent';
    await expectDenied(
      call('x', 'k8s.workload.scale', {
        namespace: 'shop',
        kind: 'daemonset',
        name: 'agent',
        replicas: 1,
      }),
      'invalid_args',
      confirmedCtx({ resourceId: ds }),
    );
    // Restarting a DaemonSet is fine.
    const { invokeId } = s.broker.begin(confirmedCtx({ resourceId: ds }));
    await handle(
      call(invokeId, 'k8s.workload.restart', {
        namespace: 'shop',
        kind: 'daemonset',
        name: 'agent',
      }),
    );
    expect(s.executor.restartKubernetesWorkload).toHaveBeenCalledTimes(1);
  });

  it('restart and scale without destructive and confirmed; no token is requested', async () => {
    for (const ctx of [context(), context({ destructive: true }), context({ confirmed: true })]) {
      await expectDenied(call('x', 'k8s.workload.restart', OWN), 'confirmation_missing', ctx);
      await expectDenied(
        call('x', 'k8s.workload.scale', { ...OWN, replicas: 2 }),
        'confirmation_missing',
        ctx,
      );
    }
    expect(s.executor.requestKubernetesRestartConfirmation).not.toHaveBeenCalled();
    expect(s.executor.requestKubernetesScaleConfirmation).not.toHaveBeenCalled();
    expect(s.executor.restartKubernetesWorkload).not.toHaveBeenCalled();
    expect(s.executor.scaleKubernetesWorkload).not.toHaveBeenCalled();
  });

  it('writes from a pod resource', async () => {
    const pod = confirmedCtx({ resourceKind: 'kubernetes.pod', resourceId: POD });
    await expectDenied(
      call('x', 'k8s.workload.restart', { namespace: 'shop', kind: 'deployment', name: 'web-1' }),
      'out_of_scope',
      pod,
    );
    await expectDenied(
      call('x', 'k8s.workload.scale', { ...OWN, replicas: 1 }),
      'out_of_scope',
      pod,
    );
  });

  it('k8s.pod.logs is not brokered at all', async () => {
    const { invokeId } = s.broker.begin(context());
    expect(
      await code(handle(call(invokeId, 'k8s.pod.logs', { namespace: 'shop', name: 'web-1' }))),
    ).toMatchObject({ code: -32602 });
    expect(executorCalls()).toBe(0);
  });

  it('Docker, UniFi and Proxmox actions on a Kubernetes resource, and k8s actions on theirs', async () => {
    await expectDenied(call('x', 'docker.container.list'), 'out_of_scope');
    await expectDenied(call('x', 'unifi.site.list'), 'out_of_scope');
    await expectDenied(call('x', 'proxmox.node.list'), 'out_of_scope');
    for (const [kind, id] of [
      ['docker.container', 'prod:c1'],
      ['unifi.device', 'prod:default:aa:bb:cc:dd:ee:01'],
      ['proxmox.guest', 'prod:pve1:qemu:101'],
    ] as const) {
      await expectDenied(
        call('x', 'k8s.namespace.list'),
        'out_of_scope',
        context({ resourceKind: kind, resourceId: id }),
      );
    }
  });

  it('a malformed resource id or kind', async () => {
    await expectDenied(
      call('x', 'k8s.namespace.list'),
      'resource_without_host',
      context({ resourceId: 'prod:shop/deployment' }),
    );
    await expectDenied(
      call('x', 'k8s.namespace.list'),
      'resource_without_host',
      context({ resourceId: POD }),
    );
    await expectDenied(
      call('x', 'k8s.namespace.list'),
      'resource_without_host',
      context({ resourceKind: 'kubernetes.pod', resourceId: RES }),
    );
    await expectDenied(
      call('x', 'k8s.namespace.list'),
      'resource_without_host',
      context({ resourceKind: 'kubernetes.node' }),
    );
  });

  it('foreign argument families and bad values are invalid params', async () => {
    const { invokeId } = s.broker.begin(context());
    for (const params of [
      call(invokeId, 'k8s.pod.list', { namespace: 'shop', id: 'c1' }),
      call(invokeId, 'k8s.pod.list', { namespace: 'shop', vmid: 101 }),
      call(invokeId, 'docker.container.list', { namespace: 'shop' }),
      call(invokeId, 'proxmox.node.list', { replicas: 1 }),
      call(invokeId, 'k8s.pod.list', { namespace: 'Shop' }),
      call(invokeId, 'k8s.workload.list', { namespace: 'shop', kind: 'pod' }),
      call(invokeId, 'k8s.workload.scale', { ...OWN, replicas: '2' }),
      call(invokeId, 'k8s.workload.scale', { ...OWN, replicas: 1.5 }),
    ]) {
      expect(await code(handle(params))).toMatchObject({ code: -32602 });
    }
    expect(executorCalls()).toBe(0);
  });

  it('call limit and deadline also apply', async () => {
    const { invokeId } = s.broker.begin(context());
    for (let i = 0; i < MAX_EXECUTOR_CALLS_PER_INVOKE; i++) {
      await handle(call(invokeId, 'k8s.namespace.list'));
    }
    expect(await code(handle(call(invokeId, 'k8s.namespace.list')))).toMatchObject({
      code: -32002,
    });
    const late = s.broker.begin(context({ deadline: s.time.now().getTime() - 1 }));
    expect(await code(handle(call(late.invokeId, 'k8s.namespace.list')))).toMatchObject({
      code: -32003,
    });
  });
});

describe('Kubernetes executor errors and the sentinel token', () => {
  it('maps failures, audits writes with the workload, keeps the token out of everything', async () => {
    const warn = vi.spyOn(Logger.prototype, 'warn');
    const error = vi.spyOn(Logger.prototype, 'error');
    const { invokeId } = s.broker.begin(confirmedCtx());
    s.executor.scaleKubernetesWorkload.mockRejectedValueOnce(
      new ExecutorActionError('confirmation_invalid'),
    );
    const failed = await code(
      handle(call(invokeId, 'k8s.workload.scale', { ...OWN, replicas: 4 })),
    );
    expect(failed).toMatchObject({ code: -32010, message: 'executor_error:confirmation_invalid' });
    s.executor.restartKubernetesWorkload.mockRejectedValueOnce(
      new Error(`dial tcp 10.0.0.5:6443 refused ${SENTINEL}`),
    );
    const second = await code(handle(call(invokeId, 'k8s.workload.restart', OWN)));
    expect(second.message).toBe('executor_error:executor_unavailable');
    s.executor.requestKubernetesRestartConfirmation.mockRejectedValueOnce(
      new ExecutorActionError('upstream_unavailable'),
    );
    await code(handle(call(invokeId, 'k8s.workload.restart', OWN)));
    expect(JSON.stringify([failed, second, warn.mock.calls, error.mock.calls])).not.toMatch(
      /10\.0\.0\.5/,
    );
    expect(JSON.stringify([failed, second, warn.mock.calls])).not.toContain(SENTINEL);
    const entries = (await s.auditLog('plugin.executor_invoke')).sort((a, b) =>
      String((a.details as { error: string }).error).localeCompare(
        String((b.details as { error: string }).error),
      ),
    );
    expect(entries).toMatchObject([
      {
        outcome: 'failure',
        details: { error: 'confirmation_invalid', cluster: 'prod', replicas: 4, name: 'web' },
      },
      { outcome: 'failure', details: { error: 'executor_unavailable' } },
      { outcome: 'failure', details: { error: 'upstream_unavailable' } },
    ]);
    expect(JSON.stringify(await s.auditLog('plugin.'))).not.toContain(SENTINEL);
  });
});

describe('Docker, UniFi and Proxmox stay byte-identical', () => {
  it('audit details of a Docker start carry no Kubernetes fields', async () => {
    const { invokeId } = s.broker.begin({
      ...context(),
      pluginId: 'docker',
      resourceKind: 'docker.container',
      resourceId: 'lab:c1',
    });
    await handle(call(invokeId, 'docker.container.start', { id: 'c1' }, 'lab'), 'docker');
    const [entry] = await s.auditLog('plugin.executor_invoke');
    expect(entry!.details).toEqual({
      executorAction: 'docker.container.start',
      host: 'lab',
      containerId: 'c1',
      resourceKind: 'docker.container',
      resourceId: 'lab:c1',
    });
  });

  it('audit details of a UniFi restart carry no Kubernetes fields', async () => {
    const mac = 'aa:bb:cc:dd:ee:01';
    const { invokeId } = s.broker.begin({
      ...confirmedCtx(),
      pluginId: 'unifi',
      resourceKind: 'unifi.device',
      resourceId: `lab:default:${mac}`,
    });
    await handle(call(invokeId, 'unifi.device.restart', { site: 'default', mac }, 'lab'), 'unifi');
    const [entry] = await s.auditLog('plugin.executor_invoke');
    expect(entry!.details).toEqual({
      executorAction: 'unifi.device.restart',
      host: 'lab',
      site: 'default',
      mac,
      resourceKind: 'unifi.device',
      resourceId: `lab:default:${mac}`,
    });
  });

  it('audit details of a Proxmox stop carry no Kubernetes fields', async () => {
    const { invokeId } = s.broker.begin({
      ...confirmedCtx(),
      pluginId: 'proxmox',
      resourceKind: 'proxmox.guest',
      resourceId: 'lab:pve1:qemu:101',
    });
    await handle(
      call(invokeId, 'proxmox.guest.stop', { node: 'pve1', type: 'qemu', vmid: 101 }, 'lab'),
      'proxmox',
    );
    const [entry] = await s.auditLog('plugin.executor_invoke');
    expect(entry!.details).toEqual({
      executorAction: 'proxmox.guest.stop',
      host: 'lab',
      cluster: 'lab',
      node: 'pve1',
      type: 'qemu',
      vmid: 101,
      resourceKind: 'proxmox.guest',
      resourceId: 'lab:pve1:qemu:101',
    });
  });
});

describe('through the plugin process', () => {
  it('never shows the plugin the token', async () => {
    const replies: unknown[] = [];
    s.spawner.last('kubernetes').behavior.invoke = async (params, core) => {
      replies.push(
        await core('core.executor.invoke', {
          invokeId: params.invokeId,
          action: 'k8s.workload.scale',
          host: 'prod',
          args: { ...OWN, replicas: 3 },
        }),
      );
      return { data: {} };
    };
    await s.actions.invoke(actor as never, 'kubernetes.workload', RES, 'scale', {
      confirm: true,
    });
    expect(replies).toMatchObject([{ result: { replicas: 3 } }]);
    expect(JSON.stringify(replies)).not.toContain(SENTINEL);
    expect(s.executor.scaleKubernetesWorkload).toHaveBeenCalledTimes(1);
  });
});
