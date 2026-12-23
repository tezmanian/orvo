import { createInterface } from 'node:readline';
import { handleInvoke } from './handlers.js';
import { RpcPeer } from './rpc.js';

// Entry point (dist/index.js). stdout carries protocol messages only; problems
// go to stderr without payloads. The plugin needs no environment, files or network.
const peer = new RpcPeer({
  write: (line) => process.stdout.write(line),
  onInvoke: handleInvoke,
  onShutdown: () => setImmediate(() => process.exit(0)),
});

const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
lines.on('line', (line) => {
  void peer.handleLine(line).catch(() => process.stderr.write('unifi plugin: internal error\n'));
});
lines.on('close', () => process.exit(0));
