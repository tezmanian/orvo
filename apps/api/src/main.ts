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

  const app = await NestFactory.create(AppModule.forRoot(config), { abortOnError: false });
  app.setGlobalPrefix('api');
  app.enableShutdownHooks();
  // Only the web UI may call the API from a browser; cookies need credentials.
  app.enableCors({
    origin: config.webOrigin,
    credentials: true,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'],
    allowedHeaders: ['Content-Type', 'X-CSRF-Token'],
  });

  // Host defaults to 127.0.0.1: Orvo is a LAN/VPN-only tool and must never be
  // exposed to the internet directly (see SPEC.md, "Security baseline").
  await app.listen(config.port, config.host);
}

bootstrap().catch((error: unknown) => {
  // Startup errors (e.g. missing executor certificates) get a readable message.
  console.error(error instanceof Error ? error.message : error);
  process.exit(1);
});
