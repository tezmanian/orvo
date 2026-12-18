import { HttpException, Injectable, Logger } from '@nestjs/common';
import { AuditService } from '../audit/audit.service.js';
import {
  type CredentialMetadata,
  ExecutorActionError,
  ExecutorClient,
} from '../executor/executor.client.js';
import { type AuthenticatedUser } from '../auth/request.js';
import { createSchema, deleteSchema, parseInput, replaceSchema } from './dto.js';

type Details = Record<string, unknown>;

/**
 * Admin operations on credentials. The secret goes to the executor and nowhere
 * else: it is not returned, not logged, not part of audit details or error
 * messages. Exactly one audit entry per create/replace/delete (success or
 * failure); a failed audit write is logged without details and never fails the
 * request (fail open, ADR 0012). This class has no logger on purpose except for
 * that audit warning.
 */
@Injectable()
export class CredentialsService {
  private readonly logger = new Logger(CredentialsService.name);

  constructor(
    private readonly executor: ExecutorClient,
    private readonly audit: AuditService,
  ) {}

  async list(actor: AuthenticatedUser): Promise<{ entries: CredentialMetadata[] }> {
    try {
      return { entries: await this.executor.listCredentials(actor) };
    } catch (error) {
      throw toHttp(error);
    }
  }

  async create(actor: AuthenticatedUser, body: unknown): Promise<CredentialMetadata> {
    const input = parseInput(createSchema, body);
    try {
      const created = await this.executor.createCredential(actor, input);
      await this.record(actor, 'credentials.create', created.id, 'success', {
        credentialType: created.type,
        name: created.name,
        status: 201,
      });
      return created;
    } catch (error) {
      await this.record(actor, 'credentials.create', undefined, 'failure', {
        credentialType: input.type,
        name: input.name,
        ...failureDetails(error),
      });
      throw toHttp(error);
    }
  }

  async replace(actor: AuthenticatedUser, id: string, body: unknown): Promise<CredentialMetadata> {
    const input = parseInput(replaceSchema, body);
    try {
      const replaced = await this.executor.replaceCredential(actor, id, input.secret);
      await this.record(actor, 'credentials.replace', id, 'success', {
        credentialType: replaced.type,
        name: replaced.name,
        status: 200,
      });
      return replaced;
    } catch (error) {
      await this.record(actor, 'credentials.replace', id, 'failure', {
        ...(await this.describe(actor, id)),
        ...failureDetails(error),
      });
      throw toHttp(error);
    }
  }

  async delete(actor: AuthenticatedUser, id: string, body: unknown): Promise<{ deleted: true }> {
    if (!deleteSchema.safeParse(body ?? {}).success) {
      // Rejected before the executor is contacted at all.
      await this.record(actor, 'credentials.delete', id, 'failure', {
        status: 400,
        code: 'confirmation_required',
      });
      parseInput(deleteSchema, body);
    }
    const known = await this.describe(actor, id);
    try {
      await this.executor.deleteCredential(actor, id);
      await this.record(actor, 'credentials.delete', id, 'success', { ...known, status: 200 });
      return { deleted: true };
    } catch (error) {
      await this.record(actor, 'credentials.delete', id, 'failure', {
        ...known,
        ...failureDetails(error),
      });
      throw toHttp(error);
    }
  }

  /** Type and name of an entry for the audit trail; best effort, never throws. */
  private async describe(actor: AuthenticatedUser, id: string): Promise<Details> {
    try {
      const entry = (await this.executor.listCredentials(actor)).find((item) => item.id === id);
      return entry ? { credentialType: entry.type, name: entry.name } : {};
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
        target: { type: 'credential', id },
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
    return new HttpException(
      { statusCode: error.status, code: error.code, message: error.message },
      error.status,
    );
  }
  return new HttpException(
    { statusCode: 500, code: 'internal_error', message: 'Internal server error' },
    500,
  );
}
