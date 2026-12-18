import {
  Body,
  Controller,
  Delete,
  Get,
  Param,
  Post,
  Put,
  Req,
  UnauthorizedException,
} from '@nestjs/common';
import { SkipAudit } from '../audit/audit.decorators.js';
import { Roles } from '../auth/decorators.js';
import { type AuthRequest, type AuthenticatedUser } from '../auth/request.js';
import { type CredentialMetadata } from '../executor/executor.client.js';
import { CredentialsService } from './credentials.service.js';
import { idSchema, parseInput } from './dto.js';

const SELF_AUDITED = 'CredentialsService writes the entry with credential type and name';

/** The acting admin comes from the session, never from the request body. */
function actorOf(request: AuthRequest): AuthenticatedUser {
  if (!request.user) throw new UnauthorizedException();
  return request.user;
}

/**
 * Admin-only credential management (ADR 0002). Write-only: responses contain
 * metadata (`id`, `type`, `name`, `created`, `updated`), never a secret. No
 * logging of bodies or params here.
 */
@Controller('credentials')
@Roles('admin')
export class CredentialsController {
  constructor(private readonly credentials: CredentialsService) {}

  @Get()
  list(@Req() request: AuthRequest): Promise<{ entries: CredentialMetadata[] }> {
    return this.credentials.list(actorOf(request));
  }

  @SkipAudit(SELF_AUDITED)
  @Post()
  create(@Req() request: AuthRequest, @Body() body: unknown): Promise<CredentialMetadata> {
    return this.credentials.create(actorOf(request), body);
  }

  @SkipAudit(SELF_AUDITED)
  @Put(':id')
  replace(
    @Req() request: AuthRequest,
    @Param('id') id: string,
    @Body() body: unknown,
  ): Promise<CredentialMetadata> {
    return this.credentials.replace(actorOf(request), parseInput(idSchema, id), body);
  }

  /** Needs `{"confirm": true}` in the body; secrets and ids never go into query strings. */
  @SkipAudit(SELF_AUDITED)
  @Delete(':id')
  delete(
    @Req() request: AuthRequest,
    @Param('id') id: string,
    @Body() body: unknown,
  ): Promise<{ deleted: true }> {
    return this.credentials.delete(actorOf(request), parseInput(idSchema, id), body);
  }
}
