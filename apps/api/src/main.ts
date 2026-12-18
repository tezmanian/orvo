import 'reflect-metadata';
import { NestFactory } from '@nestjs/core';
import { AppModule } from './app.module.js';

async function bootstrap(): Promise<void> {
  const app = await NestFactory.create(AppModule);
  app.setGlobalPrefix('api');
  app.enableShutdownHooks();

  const port = Number(process.env.ORVO_API_PORT ?? 4000);
  // Bind to localhost by default. Orvo is a LAN/VPN-only tool and must never be
  // exposed to the internet directly (see SPEC.md, "Security baseline").
  const host = process.env.ORVO_API_HOST ?? '127.0.0.1';
  await app.listen(port, host);
}

void bootstrap();
