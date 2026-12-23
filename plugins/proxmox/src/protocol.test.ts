import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { PROXMOX_EXECUTOR_ACTIONS } from './executor.js';
import { APP_ERROR, ERROR_CODES, MAX_MESSAGE_BYTES, PROTOCOL_VERSION } from './protocol.js';

const core = (path: string) =>
  readFileSync(new URL(`../../../apps/api/src/plugins/${path}`, import.meta.url), 'utf8');

describe('protocol mirror', () => {
  const protocol = core('rpc/protocol.ts');

  it('matches the core protocol constants', () => {
    expect(protocol).toContain(`PROTOCOL_VERSION = ${PROTOCOL_VERSION};`);
    expect(protocol).toContain(`MAX_MESSAGE_BYTES = ${MAX_MESSAGE_BYTES / 1024} * 1024;`);
    for (const [name, code] of Object.entries(ERROR_CODES)) {
      expect(protocol).toContain(`${name}: ${code},`);
    }
  });

  it('matches the broker error codes', () => {
    const broker = core('executor-broker.ts');
    for (const name of ['permission_denied', 'rate_limited', 'invoke_expired', 'executor_error']) {
      const code = APP_ERROR[name as keyof typeof APP_ERROR];
      expect(broker).toContain(`${name}: ${code},`);
    }
  });

  it('only uses executor actions on the broker allowlist', () => {
    for (const action of PROXMOX_EXECUTOR_ACTIONS) expect(protocol).toContain(`'${action}',`);
  });
});
