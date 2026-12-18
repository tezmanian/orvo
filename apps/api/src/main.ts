import 'reflect-metadata';
import { NestFactory } from '@nestjs/core';
import { AppModule } from './app.module.js';
import { ensureDataDir, loadConfigOrExit } from './config/config.js';

async function bootstrap(): Promise<void> {
  // Fail fast on invalid configuration, before anything else starts.
  const config = loadConfigOrExit(process.env, {
    error: (message) => console.error(message),
    exit: (code) => process.exit(code),
  });
  ensureDataDir(config.dataDir);

  const app = await NestFactory.create(AppModule.forRoot(config));
  app.setGlobalPrefix('api');
  app.enableShutdownHooks();

  // Host defaults to 127.0.0.1: Orvo is a LAN/VPN-only tool and must never be
  // exposed to the internet directly (see SPEC.md, "Security baseline").
  await app.listen(config.port, config.host);
}

void bootstrap();
