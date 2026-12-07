import { describe, it, before, after } from 'node:test';
import assert from 'node:assert';
import express from 'express';
import type { Server } from 'node:http';
import { apiAuth } from '../server/middleware/auth.js';
import { UserStore } from '../server/services/userStore.js';
import { AuthService } from '../server/services/authService.js';

// A stand-in app: apiAuth in front of a handler that answers every route, so the tests see only what
// the middleware lets through.
describe('API authentication and roles', () => {
  let server: Server;
  let base = '';
  const sessions: Record<string, string> = {};

  before(async () => {
    UserStore.resetToDefault();
    for (const role of ['READONLY', 'ANALYST', 'ADMIN'] as const) {
      const username = `apitest_${role.toLowerCase()}`;
      UserStore.create({ username, displayName: role, email: `${username}@example.com`, role, password: 'Passw0rd!' });
      sessions[role] = AuthService.loginWithPassword(username, 'Passw0rd!').sessionId;
    }
    const app = express();
    app.use('/api', apiAuth);
    app.use((req, res) => res.json({ ok: true, user: res.locals.user?.displayName ?? null }));
    await new Promise<void>(resolve => {
      server = app.listen(0, () => resolve());
    });
    const addr = server.address();
    base = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`;
  });

  after(() => {
    server.close();
    UserStore.resetToDefault();
  });

  const call = (method: string, path: string, role?: string) =>
    fetch(base + path, {
      method,
      headers: role ? { Cookie: `msec_session=${sessions[role]}` } : {},
    }).then(r => r.status);

  it('rejects requests without a login', async () => {
    assert.strictEqual(await call('GET', '/api/incidents'), 401);
    assert.strictEqual(await call('GET', '/api/connectors'), 401);
    assert.strictEqual(await call('GET', '/api/users'), 401);
    assert.strictEqual(await call('GET', '/api/auth/users'), 401);
    assert.strictEqual(await call('POST', '/api/phishpilot/reports/x/purge'), 401);
    assert.strictEqual(await call('DELETE', '/api/phishpilot/reports'), 401);
  });

  it('rejects an unknown or made-up session', async () => {
    const status = await fetch(base + '/api/incidents', { headers: { Authorization: 'Bearer not-a-session' } }).then(r => r.status);
    assert.strictEqual(status, 401);
  });

  it('keeps login, health and the Outlook add-in routes public', async () => {
    assert.strictEqual(await call('POST', '/api/auth/login'), 200);
    assert.strictEqual(await call('GET', '/api/auth/me'), 200);
    assert.strictEqual(await call('GET', '/api/health'), 200);
    assert.strictEqual(await call('GET', '/api/phishpilot/manifest.xml'), 200);
    assert.strictEqual(await call('POST', '/api/phishpilot/analyze'), 200);
  });

  it('lets READONLY read but not change anything', async () => {
    assert.strictEqual(await call('GET', '/api/incidents', 'READONLY'), 200);
    assert.strictEqual(await call('GET', '/api/phishpilot/reports', 'READONLY'), 200);
    assert.strictEqual(await call('PATCH', '/api/incidents/1/status', 'READONLY'), 403);
    assert.strictEqual(await call('POST', '/api/phishpilot/mailbox/sync', 'READONLY'), 403);
  });

  it('lets ANALYST work cases but not use admin or tenant-wide actions', async () => {
    assert.strictEqual(await call('PATCH', '/api/incidents/1/status', 'ANALYST'), 200);
    assert.strictEqual(await call('POST', '/api/phishpilot/reports/x/escalate', 'ANALYST'), 200);
    assert.strictEqual(await call('GET', '/api/connectors', 'ANALYST'), 403);
    assert.strictEqual(await call('GET', '/api/users', 'ANALYST'), 403);
    assert.strictEqual(await call('POST', '/api/phishpilot/reports/x/purge', 'ANALYST'), 403);
    assert.strictEqual(await call('POST', '/api/phishpilot/reports/x/revoke-sessions', 'ANALYST'), 403);
    assert.strictEqual(await call('DELETE', '/api/incidents', 'ANALYST'), 403);
    assert.strictEqual(await call('DELETE', '/api/incidents/1', 'ANALYST'), 200);
  });

  it('lets ADMIN do everything and records who it is', async () => {
    assert.strictEqual(await call('GET', '/api/connectors', 'ADMIN'), 200);
    assert.strictEqual(await call('POST', '/api/phishpilot/reports/x/purge', 'ADMIN'), 200);
    const body = await fetch(base + '/api/incidents', { headers: { Cookie: `msec_session=${sessions.ADMIN}` } }).then(r => r.json());
    assert.strictEqual(body.user, 'ADMIN');
  });
});
