import {
  Body,
  Controller,
  Delete,
  Get,
  Header,
  Param,
  Post,
  Req,
  UnauthorizedException,
} from '@nestjs/common';
import { SkipAudit } from '../audit/audit.decorators.js';
import { Roles } from '../auth/decorators.js';
import { type AuthRequest, type AuthenticatedUser } from '../auth/request.js';
import { type AgentList, type AgentToken } from '../executor/executor.client.js';
import { AgentsService } from './agents.service.js';
import { agentIdSchema, parseInput } from './dto.js';

const SELF_AUDITED = 'AgentsService writes the entry with agent name or id, never a token';

/** The acting admin comes from the session, never from the request body. */
function actorOf(request: AuthRequest): AuthenticatedUser {
  if (!request.user) throw new UnauthorizedException();
  return request.user;
}

/**
 * Admin-only host agent management (ADR 0013). The plaintext enrolment token
 * appears exactly once, in the response of `POST /agents/tokens`. No logging of
 * bodies or params here.
 */
@Controller('agents')
@Roles('admin')
export class AgentsController {
  constructor(private readonly agents: AgentsService) {}

  @Get()
  @Header('Cache-Control', 'no-store')
  list(@Req() request: AuthRequest): Promise<AgentList> {
    return this.agents.list(actorOf(request));
  }

  @SkipAudit(SELF_AUDITED)
  @Post('tokens')
  @Header('Cache-Control', 'no-store')
  createToken(@Req() request: AuthRequest, @Body() body: unknown): Promise<AgentToken> {
    return this.agents.createToken(actorOf(request), body);
  }

  /** Needs `{"confirm": true}` in the body. */
  @SkipAudit(SELF_AUDITED)
  @Delete(':id')
  revoke(
    @Req() request: AuthRequest,
    @Param('id') id: string,
    @Body() body: unknown,
  ): Promise<{ revoked: true }> {
    return this.agents.revoke(actorOf(request), parseInput(agentIdSchema, id), body);
  }
}
