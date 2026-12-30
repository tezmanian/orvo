import 'reflect-metadata';
import { Logger } from '@nestjs/common';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ExecutorActionError } from '../executor/executor.client.js';
import {
  MAX_EXECUTOR_CALLS_PER_INVOKE,
  parseDococdProjectResource,
  type InvokeContext,
} from './executor-broker.js';
import { executorInvokeParamsSchema } from './rpc/protocol.js';
import { dococdManifest, dockerManifest, PluginStack } from './test-support.js';

let s: PluginStack;
const actor = { id: 'u-op', role: 'operator' };
const RES = 'doco:main:web';
const PROJECT = { name: 'web', context: 'main' };

beforeEach(async () => {
  s = await new PluginStack().start({ dococd: dococdManifest(), docker: dockerManifest() });
  await s.enable('dococd');
  await s.enable('docker');
});
afterEach(() => {
  vi.restoreAllMocks();
  return s.stop();
});

const context = (over: Partial<InvokeContext> = {}): InvokeContext => ({
  pluginId: 'dococd',
  actor,
  resourceKind: 'dococd.project',
  resourceId: RES,
  destructive: false,
  confirmed: false,
  deadline: s.time.now().getTime() + 30_000,
  ...over,
});
const confirmedCtx = () => context({ destructive: true, confirmed: true });

const call = (invokeId: string, action: string, args: object = {}, host = 'doco') => ({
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

const handle = (params: unknown, plugin = 'dococd') =>
  s.broker.handle(plugin, 'core.executor.invoke', params);
const executorCalls = (): number =>
  Object.values(s.executor).reduce((n, fn) => n + fn.mock.calls.length, 0);

describe('parseDococdProjectResource', () => {
  it('splits endpoint, context and project', () => {
    expect(parseDococdProjectResource(RES)).toEqual({
      endpoint: 'doco',
      context: 'main',
      project: 'web',
    });
  });

  it('rejects malformed ids', () => {
    for (const bad of [
      'doco',
      'doco:web',
      'doco:main:web:x',
      ':main:web',
      'doco::web',
      'doco:main:',
      'doco:main:Web',
      'doco:main:-web',
      'doco:ma/in:web',
      'doco:main:web/../x',
    ]) {
      expect(parseDococdProjectResource(bad), bad).toBeUndefined();
    }
  });
});

describe('allowed doco-cd calls', () => {
  it('maps reads to the executor client with the endpoint as target; reads are not audited', async () => {
    const { invokeId } = s.broker.begin(context());
    await handle(call(invokeId, 'dococd.api.health'));
    await handle(call(invokeId, 'dococd.run.list'));
    await handle(
      call(invokeId, 'dococd.run.list', { limit: 5, status: 'failed', trigger: 'poll' }),
    );
    await handle(call(invokeId, 'dococd.run.get', { id: 'run_1' }));
    await handle(call(invokeId, 'dococd.project.list', { context: 'main' }));
    await handle(call(invokeId, 'dococd.project.get', PROJECT));
    await handle(call(invokeId, 'dococd.job.list'));
    await handle(call(invokeId, 'dococd.syncwindow.list'));
    expect(s.executor.getDococdHealth).toHaveBeenCalledWith(actor, 'doco');
    expect(s.executor.listDococdRuns).toHaveBeenNthCalledWith(1, actor, 'doco', {});
    expect(s.executor.listDococdRuns).toHaveBeenNthCalledWith(2, actor, 'doco', {
      limit: 5,
      status: 'failed',
      trigger: 'poll',
    });
    expect(s.executor.getDococdRun).toHaveBeenCalledWith(actor, 'doco', 'run_1');
    expect(s.executor.listDococdProjects).toHaveBeenCalledWith(actor, 'doco', 'main');
    expect(s.executor.getDococdProject).toHaveBeenCalledWith(actor, 'doco', 'web', 'main');
    expect(s.executor.listDococdJobs).toHaveBeenCalledWith(actor, 'doco');
    expect(s.executor.listDococdSyncWindows).toHaveBeenCalledWith(actor, 'doco');
    expect(await s.auditLog('plugin.executor_invoke')).toEqual([]);
  });

  it('starts the own project and triggers a poll without confirmation or token; both are audited', async () => {
    const { invokeId } = s.broker.begin(context());
    await handle(call(invokeId, 'dococd.project.start', { ...PROJECT, timeout: 20 }));
    await handle(call(invokeId, 'dococd.poll.trigger', { name: 'org/repo' }));
    expect(s.executor.startDococdProject).toHaveBeenCalledWith(actor, 'doco', {
      name: 'web',
      context: 'main',
      timeout: 20,
    });
    expect(s.executor.triggerDococdPoll).toHaveBeenCalledWith(actor, 'doco', 'org/repo');
    expect(s.executor.requestDococdConfirmation).not.toHaveBeenCalled();
    const audit = await s.auditLog('plugin.executor_invoke');
    expect(audit).toHaveLength(2);
    expect(
      audit.find(
        (e) => (e.details as { executorAction: string }).executorAction === 'dococd.project.start',
      ),
    ).toMatchObject({
      actor: 'u-op',
      outcome: 'success',
      details: {
        host: 'doco',
        endpoint: 'doco',
        name: 'web',
        context: 'main',
        resourceKind: 'dococd.project',
        resourceId: RES,
      },
    });
    expect(
      audit.find(
        (e) => (e.details as { executorAction: string }).executorAction === 'dococd.poll.trigger',
      ),
    ).toMatchObject({
      outcome: 'success',
      details: { name: 'org/repo' },
    });
  });

  it.each([
    ['dococd.project.stop', { ...PROJECT, timeout: 10 }],
    ['dococd.project.restart', PROJECT],
    ['dococd.project.recreate', { ...PROJECT, service: 'app' }],
    ['dococd.project.recreate', PROJECT],
    ['dococd.job.run', { name: 'nightly', context: 'main', stack: 'web', wait: true, timeout: 30 }],
    ['dococd.job.run', { name: 'nightly', context: 'main', stack: 'web' }],
  ])(
    '%s: token and action carry identical params; token stays in the core',
    async (action, args) => {
      const warn = vi.spyOn(Logger.prototype, 'warn');
      const { invokeId } = s.broker.begin(confirmedCtx());
      const result = await handle(call(invokeId, action, args));
      expect(s.executor.requestDococdConfirmation).toHaveBeenCalledWith(
        actor,
        action,
        'doco',
        args,
      );
      expect(s.executor.runDococdDestructive).toHaveBeenCalledWith(
        actor,
        action,
        'doco',
        args,
        'tok-secret',
      );
      // Token first, then the action.
      expect(s.executor.requestDococdConfirmation.mock.invocationCallOrder[0]).toBeLessThan(
        s.executor.runDococdDestructive.mock.invocationCallOrder[0]!,
      );
      expect(s.executor.requestDococdConfirmation.mock.calls[0]![3]).toEqual(
        s.executor.runDococdDestructive.mock.calls[0]![3],
      );
      expect(JSON.stringify(result)).not.toContain('tok-secret');
      expect(JSON.stringify(warn.mock.calls)).not.toContain('tok-secret');
      expect(await s.auditLog('plugin.executor_invoke')).toMatchObject([
        { outcome: 'success', details: { executorAction: action } },
      ]);
      expect(JSON.stringify(await s.auditLog('plugin.'))).not.toContain('tok-secret');
    },
  );

  it('never puts the token into an error, a log line or the audit trail when the action fails', async () => {
    const warn = vi.spyOn(Logger.prototype, 'warn');
    const error = vi.spyOn(Logger.prototype, 'error');
    const { invokeId } = s.broker.begin(confirmedCtx());
    s.executor.runDococdDestructive.mockRejectedValueOnce(new ExecutorActionError('forbidden'));
    const failed = await code(handle(call(invokeId, 'dococd.project.stop', PROJECT)));
    expect(failed).toMatchObject({ code: -32010, message: 'executor_error:forbidden' });
    s.executor.runDococdDestructive.mockRejectedValueOnce(
      new Error('POST https://doco/v1/api tok-secret failed'),
    );
    const second = await code(handle(call(invokeId, 'dococd.project.restart', PROJECT)));
    expect(second).toMatchObject({ message: 'executor_error:executor_unavailable' });
    const everything = JSON.stringify([
      failed,
      second,
      warn.mock.calls,
      error.mock.calls,
      await s.auditLog('plugin.'),
    ]);
    expect(everything).not.toContain('tok-secret');
    const entries = await s.auditLog('plugin.executor_invoke');
    expect(entries).toHaveLength(2);
    expect(entries.map((e) => [e.outcome, (e.details as { error?: string }).error]).sort()).toEqual(
      [
        ['failure', 'executor_unavailable'],
        ['failure', 'forbidden'],
      ],
    );
  });

  it('does not retry a forbidden answer of the executor', async () => {
    const { invokeId } = s.broker.begin(confirmedCtx());
    s.executor.runDococdDestructive.mockRejectedValueOnce(new ExecutorActionError('forbidden'));
    await code(handle(call(invokeId, 'dococd.project.stop', PROJECT)));
    expect(s.executor.runDococdDestructive).toHaveBeenCalledTimes(1);
    expect(s.executor.requestDococdConfirmation).toHaveBeenCalledTimes(1);
  });
});

describe('doco-cd refusals (permission_denied, audited, executor untouched)', () => {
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

  it('another endpoint', async () => {
    await expectDenied(call('x', 'dococd.api.health', {}, 'other'), 'out_of_scope');
    await expectDenied(call('x', 'dococd.run.list', {}, 'other'), 'out_of_scope');
    await expectDenied(call('x', 'dococd.job.list', {}, 'other'), 'out_of_scope');
    await expectDenied(call('x', 'dococd.project.start', PROJECT, 'other'), 'out_of_scope');
    await expectDenied(
      call('x', 'dococd.poll.trigger', { name: 'org/repo' }, 'other'),
      'out_of_scope',
    );
    await expectDenied(
      call('x', 'dococd.project.stop', PROJECT, 'other'),
      'out_of_scope',
      confirmedCtx(),
    );
  });

  it('another project or context for project.get and every project write', async () => {
    for (const args of [
      { ...PROJECT, name: 'db' },
      { ...PROJECT, context: 'other' },
    ]) {
      await expectDenied(call('x', 'dococd.project.get', args), 'out_of_scope');
      await expectDenied(call('x', 'dococd.project.start', args), 'out_of_scope');
      for (const verb of ['stop', 'restart', 'recreate']) {
        await expectDenied(
          call('x', `dococd.project.${verb}`, args),
          'out_of_scope',
          confirmedCtx(),
        );
      }
    }
  });

  it('project.list only for the own context and never without one', async () => {
    await expectDenied(call('x', 'dococd.project.list', { context: 'other' }), 'out_of_scope');
    await expectDenied(call('x', 'dococd.project.list'), 'invalid_args');
  });

  it('job.run only for the own context and stack', async () => {
    const job = { name: 'nightly', context: 'main', stack: 'web' };
    await expectDenied(
      call('x', 'dococd.job.run', { ...job, stack: 'db' }),
      'out_of_scope',
      confirmedCtx(),
    );
    await expectDenied(
      call('x', 'dococd.job.run', { ...job, context: 'other' }),
      'out_of_scope',
      confirmedCtx(),
    );
    await expectDenied(
      call('x', 'dococd.job.run', { name: 'nightly', context: 'main' }),
      'invalid_args',
      confirmedCtx(),
    );
    await expectDenied(
      call('x', 'dococd.job.run', { name: 'nightly', stack: 'web' }),
      'invalid_args',
      confirmedCtx(),
    );
    // timeout without wait=true is refused by the executor; the broker does not forward it.
    await expectDenied(
      call('x', 'dococd.job.run', { ...job, timeout: 10 }),
      'invalid_args',
      confirmedCtx(),
    );
    await expectDenied(
      call('x', 'dococd.job.run', { ...job, wait: false, timeout: 10 }),
      'invalid_args',
      confirmedCtx(),
    );
  });

  it('missing required and surplus fields are invalid_args', async () => {
    await expectDenied(call('x', 'dococd.project.start', { name: 'web' }), 'invalid_args');
    await expectDenied(call('x', 'dococd.project.start', { context: 'main' }), 'invalid_args');
    await expectDenied(call('x', 'dococd.project.get', { name: 'web' }), 'invalid_args');
    await expectDenied(call('x', 'dococd.run.get', {}), 'invalid_args');
    await expectDenied(call('x', 'dococd.poll.trigger', {}), 'invalid_args');
    await expectDenied(call('x', 'dococd.api.health', { limit: 1 }), 'invalid_args');
    await expectDenied(call('x', 'dococd.job.list', { name: 'x' }), 'invalid_args');
    await expectDenied(call('x', 'dococd.run.list', { id: 'r1' }), 'invalid_args');
    await expectDenied(
      call('x', 'dococd.project.start', { ...PROJECT, service: 'app' }),
      'invalid_args',
    );
    await expectDenied(
      call('x', 'dococd.project.stop', { ...PROJECT, service: 'app' }),
      'invalid_args',
      confirmedCtx(),
    );
    await expectDenied(
      call('x', 'dococd.poll.trigger', { name: 'org/repo', context: 'main' }),
      'invalid_args',
    );
    await expectDenied(
      call('x', 'dococd.project.list', { context: 'main', name: 'web' }),
      'invalid_args',
    );
  });

  it('destructive actions without destructive and confirmed; no token is requested', async () => {
    const job = { name: 'nightly', context: 'main', stack: 'web' };
    for (const ctx of [context(), context({ destructive: true }), context({ confirmed: true })]) {
      for (const verb of ['stop', 'restart', 'recreate']) {
        await expectDenied(
          call('x', `dococd.project.${verb}`, PROJECT),
          'confirmation_missing',
          ctx,
        );
      }
      await expectDenied(call('x', 'dococd.job.run', job), 'confirmation_missing', ctx);
    }
    expect(s.executor.requestDococdConfirmation).not.toHaveBeenCalled();
    expect(s.executor.runDococdDestructive).not.toHaveBeenCalled();
  });

  it('a read-only context allows only the read actions', async () => {
    const ro = context({ mode: 'read-only' });
    const { invokeId } = s.broker.begin(ro);
    await handle(call(invokeId, 'dococd.job.list'));
    await handle(call(invokeId, 'dococd.run.list'));
    expect(s.executor.listDococdJobs).toHaveBeenCalledTimes(1);
    for (const [action, args] of [
      ['dococd.project.start', PROJECT],
      ['dococd.poll.trigger', { name: 'org/repo' }],
      ['dococd.project.stop', PROJECT],
      ['dococd.job.run', { name: 'n', context: 'main', stack: 'web' }],
    ] as const) {
      await expectDenied(call('x', action, args), 'read_only_context', ro);
    }
  });

  it('other families on a dococd.project, and doco-cd actions on other resources', async () => {
    await expectDenied(call('x', 'docker.container.list', {}), 'out_of_scope');
    await expectDenied(call('x', 'proxmox.node.list', {}), 'out_of_scope');
    await expectDenied(
      call('x', 'dococd.job.list'),
      'out_of_scope',
      context({ resourceKind: 'docker.container', resourceId: 'doco:c1' }),
    );
    await expectDenied(
      call('x', 'dococd.job.list'),
      'out_of_scope',
      context({ resourceKind: 'proxmox.guest', resourceId: 'doco:pve1:qemu:101' }),
    );
  });

  it('a malformed resource id or kind', async () => {
    await expectDenied(
      call('x', 'dococd.job.list'),
      'resource_without_host',
      context({ resourceId: 'doco:main' }),
    );
    await expectDenied(
      call('x', 'dococd.job.list'),
      'resource_without_host',
      context({ resourceKind: 'dococd.stack' }),
    );
  });

  it('calls of a plugin without an invoke context or permission', async () => {
    expect(await code(handle(call('nope', 'dococd.job.list')))).toMatchObject({ code: -32001 });
    expect(executorCalls()).toBe(0);
  });

  it('call limit and deadline also apply', async () => {
    const { invokeId } = s.broker.begin(context());
    for (let i = 0; i < MAX_EXECUTOR_CALLS_PER_INVOKE; i++) {
      await handle(call(invokeId, 'dococd.job.list'));
    }
    expect(await code(handle(call(invokeId, 'dococd.job.list')))).toMatchObject({ code: -32002 });
    const late = s.broker.begin(context({ deadline: s.time.now().getTime() - 1 }));
    expect(await code(handle(call(late.invokeId, 'dococd.job.list')))).toMatchObject({
      code: -32003,
    });
  });
});

describe('doco-cd argument schema', () => {
  const base = { invokeId: 'abc', host: 'doco' };
  const ok = (action: string, args: object): boolean =>
    executorInvokeParamsSchema.safeParse({ ...base, action, args }).success;

  it('accepts the documented shapes', () => {
    expect(
      ok('dococd.run.list', { limit: 200, status: 'failed', trigger: 'mirror_compaction' }),
    ).toBe(true);
    expect(ok('dococd.run.get', { id: 'Abc_1-2' })).toBe(true);
    expect(ok('dococd.poll.trigger', { name: 'Org/Repo.git' })).toBe(true);
    expect(ok('dococd.job.run', { name: 'Nightly.Job', context: 'main', stack: 'web' })).toBe(true);
    expect(ok('dococd.project.recreate', { name: 'web', service: 'App', timeout: 120 })).toBe(true);
  });

  it('rejects unknown actions: delete, storage, stack and profiling are not offered', () => {
    for (const action of [
      'dococd.project.delete',
      'dococd.storage.compact',
      'dococd.stack.deploy',
      'dococd.stack.remove',
      'dococd.profile.heap',
      'dococd.mcp.call',
      'dococd.run.cancel',
      'dococd',
    ]) {
      expect(ok(action, {}), action).toBe(false);
    }
  });

  it('rejects unknown, foreign-family and mistyped fields', () => {
    expect(ok('dococd.job.list', { extra: 1 })).toBe(false);
    for (const args of [
      { vmid: 101 },
      { node: 'pve1' },
      { site: 'default' },
      { all: true },
      { namespace: 'shop' },
      { interface: 'wg0' },
    ]) {
      expect(ok('dococd.job.list', args), JSON.stringify(args)).toBe(false);
    }
    // doco-cd fields on other families
    for (const action of [
      'docker.container.list',
      'unifi.site.list',
      'proxmox.node.list',
      'k8s.pod.list',
    ]) {
      expect(ok(action, { context: 'main' }), action).toBe(false);
      expect(ok(action, { timeout: 5 }), action).toBe(false);
      expect(ok(action, { limit: 5 }), action).toBe(false);
    }
  });

  it('rejects bad patterns and ranges', () => {
    for (const [action, args] of [
      ['dococd.run.list', { limit: 0 }],
      ['dococd.run.list', { limit: 201 }],
      ['dococd.run.list', { limit: 1.5 }],
      ['dococd.run.list', { status: 'unknown' }],
      ['dococd.run.list', { trigger: 'cron' }],
      ['dococd.run.get', { id: '../x' }],
      ['dococd.run.get', { id: 'a'.repeat(65) }],
      ['dococd.project.get', { name: 'Web', context: 'main' }],
      ['dococd.project.get', { name: 'we/b', context: 'main' }],
      ['dococd.project.get', { name: 'a'.repeat(101), context: 'main' }],
      ['dococd.project.get', { name: 'web', context: 'a'.repeat(64) }],
      ['dococd.project.get', { name: 'web', context: '-x' }],
      ['dococd.project.recreate', { name: 'web', service: 'a'.repeat(64) }],
      ['dococd.project.start', { name: 'web', timeout: 0 }],
      ['dococd.project.start', { name: 'web', timeout: 121 }],
      ['dococd.project.start', { name: 'web', timeout: '5' }],
      ['dococd.poll.trigger', { name: 'org/../repo x' }],
      ['dococd.poll.trigger', { name: '/org' }],
      ['dococd.job.run', { name: 'job/x', context: 'main', stack: 'web' }],
      ['dococd.job.run', { name: 'job', context: 'main', stack: 'Web' }],
      ['dococd.job.run', { name: 'job', wait: 'true' }],
    ] as const) {
      expect(ok(action, args), `${action} ${JSON.stringify(args)}`).toBe(false);
    }
  });

  it('does not change how docker ids and Kubernetes names are checked', () => {
    expect(ok('docker.container.inspect', { id: 'web_1' })).toBe(true);
    expect(ok('docker.container.inspect', { id: 'a/b' })).toBe(false);
    expect(ok('docker.container.inspect', { id: 'a'.repeat(129) })).toBe(false);
    expect(ok('k8s.workload.restart', { namespace: 'shop', kind: 'deployment', name: 'web' })).toBe(
      true,
    );
    expect(ok('k8s.workload.restart', { namespace: 'shop', kind: 'deployment', name: 'Web' })).toBe(
      false,
    );
  });
});
