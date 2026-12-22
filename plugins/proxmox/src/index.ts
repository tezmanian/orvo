import { realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { PluginServer } from './rpc.js';

/** Wires the server to stdio. stdout carries protocol lines only. */
export function main(): void {
  const pluginId = process.env['ORVO_PLUGIN_ID'];
  if (!pluginId) {
    process.stderr.write('ORVO_PLUGIN_ID is not set\n');
    process.exit(1);
  }
  const server = new PluginServer({
    pluginId,
    write: (line) => process.stdout.write(`${line}\n`),
    onExit: () => {
      process.stdin.pause();
      // Let pending stdout writes flush before leaving.
      process.exitCode = 0;
      setImmediate(() => process.exit(0));
    },
  });
  process.stdin.on('data', (chunk: Buffer) => server.receive(chunk));
  process.stdin.on('end', () => server.end());
}

const entry = process.argv[1];
if (entry !== undefined && realpathSync(entry) === realpathSync(fileURLToPath(import.meta.url))) {
  main();
}
