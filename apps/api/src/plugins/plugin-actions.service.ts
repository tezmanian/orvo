import {
  BadGatewayException,
  BadRequestException,
  ConflictException,
  ForbiddenException,
  GatewayTimeoutException,
  Inject,
  Injectable,
  Logger,
  NotFoundException,
  ServiceUnavailableException,
} from '@nestjs/common';
import { AuditService } from '../audit/audit.service.js';
import { CLOCK, type Clock } from '../auth/clock.js';
import { type Role, roleAtLeast } from '../auth/roles.js';
import { type ActionView, invokeBodySchema } from './dto.js';
import { CapabilityRegistryService, type RegisteredAction } from './capability-registry.service.js';
import { ExecutorBroker } from './executor-broker.js';
import { PluginCatalogService } from './plugin-catalog.service.js';
import { PluginInvokeError, PluginSupervisorService } from './plugin-supervisor.service.js';
import { MAX_INVOKE_INPUT_BYTES } from './rpc/protocol.js';

/** How long one `plugin.invoke` may take. */
export const INVOKE_TIMEOUT_MS = 30_000;

export interface InvokeActor {
  id: string;
  role: Role;
}

/**
 * Resolves and runs plugin actions for a resource (ADR 0003). The order of
 * checks is fixed and every outcome - success, plugin failure and each
 * rejection - writes one audit entry `plugin.action_invoke` (target = plugin,
 * details: action, resource, result/reason and the NAMES of the input fields,
 * never their values):
 *
 * 1. role at least `operator`; 2. the action exists for the kind and is
 * available (all required capabilities provided by running plugins);
 * 3. body and input validated against the action's schema; 4. destructive
 * actions need `confirm: true`; 5. the plugin still holds its approved
 * permissions (`executor.invoke`); 6. the plugin is running; 7. `plugin.invoke`.
 * A plugin reaches the executor only through the {@link ExecutorBroker}.
 */
@Injectable()
export class PluginActionsService {
  private readonly logger = new Logger(PluginActionsService.name);

  constructor(
    private readonly registry: CapabilityRegistryService,
    private readonly catalog: PluginCatalogService,
    private readonly supervisor: PluginSupervisorService,
    private readonly broker: ExecutorBroker,
    private readonly audit: AuditService,
    @Inject(CLOCK) private readonly clock: Clock,
  ) {}

  async actionsFor(kind: string, _resourceId: string): Promise<ActionView[]> {
    return (await this.registry.actionsFor(kind)).map((a) => ({
      id: a.id,
      pluginId: a.pluginId,
      label: a.label,
      description: a.description,
      destructive: a.destructive,
      confirm: a.confirm,
      input: a.input,
    }));
  }

  async invoke(
    actor: InvokeActor,
    kind: string,
    resourceId: string,
    actionId: string,
    body: unknown,
  ): Promise<{ data: Record<string, unknown> | null }> {
    const base = { actionId, resourceKind: kind, resourceId };
    const refuse = async <E extends Error>(
      pluginId: string | null,
      reason: string,
      error: E,
      extra: Record<string, unknown> = {},
    ): Promise<never> => {
      await this.record(actor, pluginId, 'failure', { ...base, reason, ...extra });
      throw error;
    };

    if (!roleAtLeast(actor.role, 'operator')) {
      return refuse(
        null,
        'role_required',
        new ForbiddenException({ statusCode: 403, code: 'permission_denied' }),
      );
    }

    const matches = (await this.registry.actionsFor(kind)).filter((a) => a.id === actionId);
    if (matches.length === 0) {
      return refuse(
        null,
        'action_not_found',
        new NotFoundException({ statusCode: 404, code: 'action_not_found' }),
      );
    }
    if (matches.length > 1) {
      return refuse(
        null,
        'ambiguous_action',
        new ConflictException({ statusCode: 409, code: 'ambiguous_action' }),
      );
    }
    const action = matches[0] as RegisteredAction;
    const pluginId = action.pluginId;

    const parsedBody = invokeBodySchema.safeParse(body ?? {});
    if (
      !parsedBody.success ||
      JSON.stringify(parsedBody.data.input ?? {}).length > MAX_INVOKE_INPUT_BYTES
    ) {
      const issues = parsedBody.success
        ? [{ path: 'input', rule: 'too_big' }]
        : parsedBody.error.issues.map((i) => ({ path: i.path.join('.'), rule: i.code }));
      return refuse(
        pluginId,
        'invalid_body',
        new BadRequestException({ statusCode: 400, code: 'invalid_request', issues }),
        { issues },
      );
    }
    const confirm = parsedBody.data.confirm === true;
    const checked = action.validator.safeParse(parsedBody.data.input ?? {});
    if (!checked.success) {
      const issues = checked.error.issues.map((i) => ({ path: i.path.join('.'), rule: i.code }));
      return refuse(
        pluginId,
        'invalid_input',
        new BadRequestException({
          statusCode: 400,
          code: 'invalid_input',
          message: 'Invalid input',
          issues,
        }),
        { inputFields: Object.keys(parsedBody.data.input ?? {}), issues },
      );
    }
    const input = checked.data;
    const inputFields = Object.keys(input);

    if (action.destructive && !confirm) {
      return refuse(
        pluginId,
        'confirmation_required',
        new ConflictException({ statusCode: 409, code: 'confirmation_required' }),
        { inputFields },
      );
    }

    if (!(await this.stillApproved(action))) {
      return refuse(
        pluginId,
        'permission_denied',
        new ForbiddenException({ statusCode: 403, code: 'permission_denied' }),
        { inputFields },
      );
    }

    const context = this.broker.begin({
      pluginId,
      actor: { id: actor.id, role: actor.role },
      resourceKind: kind,
      resourceId,
      destructive: action.destructive,
      confirmed: confirm,
      deadline: this.clock.now().getTime() + INVOKE_TIMEOUT_MS,
    });
    try {
      const result = await this.supervisor.invoke(
        pluginId,
        { invokeId: context.invokeId, action: actionId, resourceKind: kind, resourceId, input },
        INVOKE_TIMEOUT_MS,
      );
      await this.record(actor, pluginId, 'success', { ...base, inputFields, confirmed: confirm });
      return { data: result.data ?? null };
    } catch (error) {
      const failure = error instanceof PluginInvokeError ? error.kind : 'plugin_error';
      this.logger.warn(`Plugin action ${pluginId}/${actionId} failed: ${failure}`);
      const exception =
        failure === 'plugin_unavailable'
          ? new ServiceUnavailableException({ statusCode: 503, code: 'plugin_unavailable' })
          : failure === 'plugin_timeout'
            ? new GatewayTimeoutException({ statusCode: 504, code: 'plugin_timeout' })
            : new BadGatewayException({ statusCode: 502, code: 'plugin_error' });
      return refuse(pluginId, failure, exception, { inputFields, confirmed: confirm });
    } finally {
      context.end();
    }
  }

  /** The registry may be a moment behind the catalog; the approval is re-read on every invoke. */
  private async stillApproved(action: RegisteredAction): Promise<boolean> {
    try {
      const record = await this.catalog.get(action.pluginId);
      if (record.state !== 'enabled') return false;
      const approved = record.approvedPermissions ?? [];
      return !action.usesExecutor || approved.includes('executor.invoke');
    } catch {
      return false;
    }
  }

  /** Audit write that never fails the request (fail open, ADR 0012). */
  private async record(
    actor: InvokeActor,
    pluginId: string | null,
    result: 'success' | 'failure',
    details: Record<string, unknown>,
  ): Promise<void> {
    try {
      await this.audit.record({
        actor: actor.id,
        action: 'plugin.action_invoke',
        target: pluginId ? { type: 'plugin', id: pluginId } : { type: 'resource' },
        result,
        details,
      });
    } catch (error) {
      this.logger.error(
        `AUDIT WRITE FAILED action=plugin.action_invoke error=${error instanceof Error ? error.name : '?'}`,
      );
    }
  }
}
