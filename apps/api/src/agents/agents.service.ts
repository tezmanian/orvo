import { HttpException, Injectable, Logger } from '@nestjs/common';
import { AuditService } from '../audit/audit.service.js';
import { type AuthenticatedUser } from '../auth/request.js';
import {
  type AgentList,
  type AgentToken,
  ExecutorActionError,
  ExecutorClient,
} from '../executor/executor.client.js';
import { createTokenSchema, parseInput, revokeSchema } from './dto.js';

type Details = Record<string, unknown>;

/**
 * Admin operations on host agents. The plaintext enrolment token is returned to
 * the caller once and nowhere else: not logged, not part of audit details or
 * error messages. Exactly one audit entry per token creation and revocation
 * (success or failure); a failed audit write is logged without details and
 * never fails the request (fail open, ADR 0012).
 */
@Injectable()
export class AgentsService {
  private readonly logger = new Logger(AgentsService.name);

  constructor(
    private readonly executor: ExecutorClient,
    private readonly audit: AuditService,
  ) {}

  async list(actor: AuthenticatedUser): Promise<AgentList> {
    try {
      return await this.executor.listAgents(actor);
    } catch (error) {
      throw toHttp(error);
    }
  }

  async createToken(actor: AuthenticatedUser, body: unknown): Promise<AgentToken> {
    const input = parseInput(createTokenSchema, body);
    try {
      const created = await this.executor.createAgentToken(actor, input.name);
      await this.record(actor, 'agents.token_create', undefined, 'success', {
        name: input.name,
        status: 201,
      });
      return created;
    } catch (error) {
      await this.record(actor, 'agents.token_create', undefined, 'failure', {
        name: input.name,
        ...failureDetails(error),
      });
      throw toHttp(error);
    }
  }

  async revoke(actor: AuthenticatedUser, id: string, body: unknown): Promise<{ revoked: true }> {
    if (!revokeSchema.safeParse(body ?? {}).success) {
      // Rejected before the executor is contacted at all.
      await this.record(actor, 'agents.revoke', id, 'failure', {
        status: 400,
        code: 'confirmation_required',
      });
      parseInput(revokeSchema, body);
    }
    const known = await this.describe(actor, id);
    try {
      await this.executor.revokeAgent(actor, id);
      await this.record(actor, 'agents.revoke', id, 'success', { ...known, status: 200 });
      return { revoked: true };
    } catch (error) {
      await this.record(actor, 'agents.revoke', id, 'failure', {
        ...known,
        ...failureDetails(error),
      });
      throw toHttp(error);
    }
  }

  /** Agent name for the audit trail; best effort, never throws. */
  private async describe(actor: AuthenticatedUser, id: string): Promise<Details> {
    try {
      const entry = (await this.executor.listAgents(actor)).agents.find((a) => a.id === id);
      return entry ? { name: entry.name } : {};
    } catch {
      return {};
    }
  }

  private async record(
    actor: AuthenticatedUser,
    action: string,
    id: string | undefined,
    result: 'success' | 'failure',
    details: Details,
  ): Promise<void> {
    try {
      await this.audit.record({
        actor: actor.id,
        action,
        target: { type: 'agent', id },
        result,
        details,
      });
    } catch {
      this.logger.error(`Audit entry ${action} could not be written`);
    }
  }
}

function failureDetails(error: unknown): Details {
  return error instanceof ExecutorActionError
    ? { status: error.status, code: error.code }
    : { status: 500, code: 'internal_error' };
}

/** Fixed texts only: executor errors and anything unexpected never carry request data. */
function toHttp(error: unknown): HttpException {
  if (error instanceof HttpException) return error;
  if (error instanceof ExecutorActionError) {
    const message = error.code === 'not_found' ? 'Agent not found' : error.message;
    return new HttpException({ statusCode: error.status, code: error.code, message }, error.status);
  }
  return new HttpException(
    { statusCode: 500, code: 'internal_error', message: 'Internal server error' },
    500,
  );
}
