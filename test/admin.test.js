import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { Store } from '../src/store.js';
import { DOMAIN, PASSWORD, echo, startApp, startRProxy } from './helpers.js';

let rp;
let app;
before(async () => {
  rp = await startRProxy();
  app = await startApp(echo);
});
after(async () => {
  await rp.stop();
  await app.stop();
});

test('rejects requests without a login, accepts the session cookie', async () => {
  assert.equal((await rp.api('GET', '/api/routes', null, {})).status, 401);
  assert.equal((await rp.api('GET', '/api/routes', null, { authorization: 'Bearer x' })).status, 401);
  assert.equal((await rp.api('POST', '/api/login', { password: 'wrong' }, {})).status, 403);
  const login = await rp.api('POST', '/api/login', { password: PASSWORD }, {});
  const setCookie = login.headers.get('set-cookie');
  assert.match(setCookie, /HttpOnly; SameSite=Strict/);
  const cookie = setCookie.split(';')[0];
  assert.equal((await rp.api('GET', '/api/routes', null, { cookie })).status, 200);
  await rp.api('POST', '/api/logout', {}, { cookie });
  assert.equal((await rp.api('GET', '/api/routes', null, { cookie })).status, 401);
});

test('rejects a body that is not JSON', async () => {
  const headers = { authorization: `Bearer ${rp.token}`, 'content-type': 'text/plain' };
  assert.equal((await rp.api('POST', '/api/routes', {}, headers)).status, 415);
});

test('route lifecycle and persistence', async () => {
  const created = await rp.api('POST', '/api/routes', { subdomain: 'demo', target: app.target, auth: { password: 'topsecret' } });
  assert.equal(created.status, 201);
  assert.equal(created.body.url, `https://demo.${DOMAIN}`);
  assert.deepEqual(created.body.auth, { username: 'dev' });
  assert.ok(!JSON.stringify(created.body).includes('scrypt'));
  assert.equal((await rp.api('POST', '/api/routes', { subdomain: 'demo', target: app.target })).status, 409);
  assert.equal((await rp.api('POST', '/api/routes', { subdomain: 'x', target: '3000' })).status, 400);
  assert.equal((await rp.api('PATCH', '/api/routes/demo', { id: 'x' })).status, 400);

  const patched = await rp.api('PATCH', '/api/routes/demo', { subdomain: 'demo2', auth: null });
  assert.equal(patched.body.subdomain, 'demo2');
  assert.equal((await rp.request('demo')).status, 404);
  assert.equal((await rp.request('demo2')).status, 200);
  assert.equal((await rp.api('GET', '/api/health')).body[created.body.id].ok, true);
  assert.equal((await rp.api('GET', '/api/logs?route=demo2')).body.length, 1);

  assert.deepEqual(new Store(rp.dataDir).routes.map((r) => r.subdomain), ['demo2']);
  if (process.platform !== 'win32') assert.equal(fs.statSync(path.join(rp.dataDir, 'state.json')).mode & 0o777, 0o600);
  assert.equal((await rp.api('DELETE', '/api/routes/demo2')).status, 200);
  assert.equal((await rp.request('demo2')).status, 404);
});

test('the Caddy certificate check only allows active routes', async () => {
  await rp.store.addRoute({ subdomain: 'cert', target: app.target });
  const ask = async (domain) => (await rp.api('GET', `/api/tls-check?domain=${domain}`, null, {})).status;
  assert.equal(await ask(`cert.${DOMAIN}`), 200);
  assert.equal(await ask(`missing.${DOMAIN}`), 404);
  assert.equal(await ask('cert.other.com'), 404);
  await rp.store.updateRoute('cert', { enabled: false });
  assert.equal(await ask(`cert.${DOMAIN}`), 404);
});

test('the admin panel stays closed to the internet even if published by mistake', async () => {
  await rp.store.addRoute({ subdomain: 'admin', target: `127.0.0.1:${rp.ports.admin}` });
  assert.equal((await rp.request('admin')).status, 403);
  assert.equal((await rp.request('admin', { path: '/api/status', headers: { authorization: `Bearer ${rp.token}` } })).status, 403);
});

test('rejects admin access from a network that is not allowed', async () => {
  const closed = await startRProxy({ admin: { allowedNetworks: ['10.0.0.0/8'] } });
  assert.equal((await closed.api('GET', '/api/status')).status, 403);
  await closed.stop();
});

test('changing the password invalidates old tokens', async () => {
  const other = await startRProxy();
  assert.equal((await other.api('POST', '/api/password', { current: PASSWORD, next: 'short' })).status, 400);
  assert.equal((await other.api('POST', '/api/password', { current: PASSWORD, next: 'brand-new-password' })).status, 200);
  assert.equal((await other.api('GET', '/api/routes')).status, 401);
  await other.stop();
});
