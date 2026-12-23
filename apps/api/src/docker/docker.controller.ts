import {
  Body,
  Controller,
  Get,
  HttpCode,
  Param,
  Post,
  Query,
  Req,
  UnauthorizedException,
} from '@nestjs/common';
import { Audit } from '../audit/audit.decorators.js';
import { Roles } from '../auth/decorators.js';
import { type AuthRequest, type AuthenticatedUser } from '../auth/request.js';
import {
  type DockerConfirmation,
  type DockerContainerActionResult,
  type DockerContainerDetail,
  type DockerContainerList,
  type DockerHost,
} from '../executor/executor.client.js';
import {
  confirmationRequestSchema,
  confirmedActionSchema,
  containerIdSchema,
  hostSchema,
  listQuerySchema,
  parseInput,
} from './dto.js';
import { DockerService } from './docker.service.js';

/** The acting user comes from the session, never from the request body. */
function actorOf(request: AuthRequest): AuthenticatedUser {
  if (!request.user) throw new UnauthorizedException();
  return request.user;
}

const TARGET = 'docker.container';

/**
 * Docker hosts (the endpoints configured in the executor) and their
 * containers. Reading needs `viewer`; confirming, starting, stopping and
 * restarting need `operator`. Stop and restart are destructive: they need a
 * one-time confirmation token (ADR 0009) from `POST .../confirmations`, sent in
 * the body. Mutating routes are audited by the AuditInterceptor, which stores
 * body key names only, so the token never reaches the audit log. The audit
 * target is the container id; the host is not recorded (the decorator takes a
 * single route parameter). Bodies are never logged.
 */
@Controller('docker')
@Roles('viewer')
export class DockerController {
  constructor(private readonly docker: DockerService) {}

  @Get('hosts')
  hosts(@Req() request: AuthRequest): Promise<{ hosts: DockerHost[] }> {
    return this.docker.listHosts(actorOf(request));
  }

  @Get('hosts/:host/containers')
  containers(
    @Req() request: AuthRequest,
    @Param('host') host: string,
    @Query() query: unknown,
  ): Promise<DockerContainerList> {
    const { all } = parseInput(listQuerySchema, query);
    return this.docker.listContainers(actorOf(request), parseInput(hostSchema, host), all);
  }

  @Get('hosts/:host/containers/:id')
  container(
    @Req() request: AuthRequest,
    @Param('host') host: string,
    @Param('id') id: string,
  ): Promise<DockerContainerDetail> {
    return this.docker.inspect(
      actorOf(request),
      parseInput(hostSchema, host),
      parseInput(containerIdSchema, id),
    );
  }

  /** Issues a one-time token for `stop` or `restart`; `start` needs none. */
  @Roles('operator')
  @Audit({ action: 'docker.container_confirm', targetType: TARGET, targetParam: 'id' })
  @Post('hosts/:host/containers/:id/confirmations')
  confirm(
    @Req() request: AuthRequest,
    @Param('host') host: string,
    @Param('id') id: string,
    @Body() body: unknown,
  ): Promise<DockerConfirmation> {
    const input = parseInput(confirmationRequestSchema, body);
    const containerId = parseInput(containerIdSchema, id);
    return this.docker.requestConfirmation(
      actorOf(request),
      input.action,
      parseInput(hostSchema, host),
      containerId,
    );
  }

  @Roles('operator')
  @Audit({ action: 'docker.container_start', targetType: TARGET, targetParam: 'id' })
  @HttpCode(200)
  @Post('hosts/:host/containers/:id/start')
  start(
    @Req() request: AuthRequest,
    @Param('host') host: string,
    @Param('id') id: string,
  ): Promise<DockerContainerActionResult> {
    return this.docker.start(
      actorOf(request),
      parseInput(hostSchema, host),
      parseInput(containerIdSchema, id),
    );
  }

  @Roles('operator')
  @Audit({ action: 'docker.container_stop', targetType: TARGET, targetParam: 'id' })
  @HttpCode(200)
  @Post('hosts/:host/containers/:id/stop')
  stop(
    @Req() request: AuthRequest,
    @Param('host') host: string,
    @Param('id') id: string,
    @Body() body: unknown,
  ): Promise<DockerContainerActionResult> {
    const { confirmationToken } = parseInput(confirmedActionSchema, body);
    return this.docker.stop(
      actorOf(request),
      parseInput(hostSchema, host),
      parseInput(containerIdSchema, id),
      confirmationToken,
    );
  }

  @Roles('operator')
  @Audit({ action: 'docker.container_restart', targetType: TARGET, targetParam: 'id' })
  @HttpCode(200)
  @Post('hosts/:host/containers/:id/restart')
  restart(
    @Req() request: AuthRequest,
    @Param('host') host: string,
    @Param('id') id: string,
    @Body() body: unknown,
  ): Promise<DockerContainerActionResult> {
    const { confirmationToken } = parseInput(confirmedActionSchema, body);
    return this.docker.restart(
      actorOf(request),
      parseInput(hostSchema, host),
      parseInput(containerIdSchema, id),
      confirmationToken,
    );
  }
}
