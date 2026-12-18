import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { AuditHarness, type TestUser } from './test-support.js';

let h: AuditHarness;
beforeEach(async () => {
  h = await new AuditHarness().start();
});
afterEach(() => h.stop());

const T0 = Date.parse('2026-03-01T00:00:00.000Z');
const HOUR = 3_600_000;

async function seed(count: number): Promise<void> {
  for (let i = 0; i < count; i++) {
    await h.audit.append({
      id: `e${String(i).padStart(3, '0')}`,
      actorUserId: i % 2 === 0 ? 'actor-a' : 'actor-b',
      action: i % 3 === 0 ? 'docker.container_stop' : 'auth.login',
      outcome: 'success',
      details: { n: i },
      at: new Date(T0 + i * HOUR),
    });
  }
}

describe('GET /api/audit access', () => {
  it('lets an admin read', async () => {
    const admin = await h.user('admin');
    const res = await h.send('GET', '/api/audit', { as: admin });
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ items: [], total: 0, limit: 50, offset: 0 });
  });

  it.each(['operator', 'viewer'] as const)('answers 403 for a %s', async (role) => {
    await seed(1);
    const res = await h.send('GET', '/api/audit', { as: await h.user(role) });
    expect(res.status).toBe(403);
    expect(JSON.stringify(res.body)).not.toContain('e000');
  });

  it('answers 401 without a session', async () => {
    expect((await h.send('GET', '/api/audit')).status).toBe(401);
  });

  it('exposes no write or delete endpoint', async () => {
    const admin = await h.user('admin');
    for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) {
      const res = await h.send(method, '/api/audit', { as: admin, body: {} });
      expect(res.status, method).toBe(404);
    }
  });
});

describe('GET /api/audit output', () => {
  it('maps entries, newest first', async () => {
    await seed(2);
    const admin = await h.user('admin');
    const res = await h.send('GET', '/api/audit', { as: admin });
    expect(res.body.items[0]).toEqual({
      id: 'e001',
      at: new Date(T0 + HOUR).toISOString(),
      actor: 'actor-b',
      action: 'auth.login',
      targetType: null,
      targetId: null,
      result: 'success',
      details: { n: 1 },
    });
    expect(res.body.items.map((e: { id: string }) => e.id)).toEqual(['e001', 'e000']);
  });
});

describe('GET /api/audit pagination', () => {
  it('pages through the entries with total, limit and offset', async () => {
    await seed(25);
    const admin = await h.user('admin');
    const page = async (q: string) => (await h.send('GET', `/api/audit${q}`, { as: admin })).body;

    const first = await page('?limit=10');
    expect(first).toMatchObject({ total: 25, limit: 10, offset: 0 });
    expect(first.items).toHaveLength(10);
    expect(first.items[0].id).toBe('e024');

    const third = await page('?limit=10&offset=20');
    expect(third.items.map((e: { id: string }) => e.id)).toEqual([
      'e004',
      'e003',
      'e002',
      'e001',
      'e000',
    ]);
    expect((await page('?offset=100')).items).toEqual([]);
    expect((await page('')).items).toHaveLength(25);
    expect((await page('?limit=200')).limit).toBe(200);
    expect((await page('?limit=1')).items).toHaveLength(1);
  });
});

describe('GET /api/audit filters', () => {
  let admin: TestUser;
  beforeEach(async () => {
    await seed(12);
    admin = await h.user('admin');
  });

  const ids = async (q: string) => {
    const res = await h.send('GET', `/api/audit?${q}`, { as: admin });
    expect(res.status).toBe(200);
    return {
      ids: res.body.items.map((e: { id: string }) => e.id) as string[],
      total: res.body.total,
    };
  };

  it('filters by actor', async () => {
    const r = await ids('actor=actor-a');
    expect(r.total).toBe(6);
    expect(r.ids[0]).toBe('e010');
  });

  it('filters by exact action and by prefix', async () => {
    expect((await ids('action=docker.container_stop')).ids).toEqual([
      'e009',
      'e006',
      'e003',
      'e000',
    ]);
    expect((await ids('action=docker.*')).total).toBe(4);
    expect((await ids('action=auth.*')).total).toBe(8);
    expect((await ids('action=auth')).total).toBe(0);
  });

  it('filters by time range (inclusive)', async () => {
    const from = new Date(T0 + 2 * HOUR).toISOString();
    const to = new Date(T0 + 4 * HOUR).toISOString();
    expect((await ids(`from=${from}&to=${to}`)).ids).toEqual(['e004', 'e003', 'e002']);
    expect((await ids(`from=${to}`)).total).toBe(8);
    expect((await ids(`to=${from}`)).total).toBe(3);
  });

  it('combines filters', async () => {
    const r = await ids(`actor=actor-a&action=docker.*&from=${new Date(T0).toISOString()}&limit=1`);
    expect(r.ids).toEqual(['e006']);
    expect(r.total).toBe(2);
  });
});

describe('GET /api/audit validation', () => {
  it.each([
    'limit=0',
    'limit=201',
    'limit=abc',
    'limit=1.5',
    'offset=-1',
    'offset=x',
    'from=yesterday',
    'to=2026-13-45',
    'from=2026-03-02T00:00:00Z&to=2026-03-01T00:00:00Z',
    'action=Bad%20Action',
    'unknown=1',
    'actor=',
  ])('answers 400 for %s', async (query) => {
    const res = await h.send('GET', `/api/audit?${query}`, { as: await h.user('admin') });
    expect(res.status).toBe(400);
    expect(res.body.code).toBe('invalid_request');
  });
});
