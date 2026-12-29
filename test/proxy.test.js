import assert from 'node:assert/strict';
import http from 'node:http';
import net from 'node:net';
import { after, before, test } from 'node:test';
import { setTimeout as sleep } from 'node:timers/promises';
import { DOMAIN, basic, echo, startApp, startRProxy } from './helpers.js';

let rp;
let app;

before(async () => {
  rp = await startRProxy();
  app = await startApp((req, res) => {
    if (req.url === '/redirect') return res.writeHead(302, { location: `http://127.0.0.1:${app.port}/next?a=1` }).end();
    if (req.url === '/elsewhere') return res.writeHead(302, { location: 'https://other.example/x' }).end();
    if (req.url === '/cookies') return res.writeHead(200, { 'set-cookie': ['a=1', 'b=2'] }).end();
    if (req.url === '/stream') {
      res.write('first');
      return;
    }
    if (req.url === '/broken') {
      res.writeHead(200, { 'content-length': 100 });
      res.write('partial');
      return setTimeout(() => res.destroy(), 20);
    }
    return echo(req, res);
  });
  app.server.on('upgrade', (req, socket) => {
    socket.on('error', () => {});
    if (req.url === '/no') return socket.end('HTTP/1.1 403 Forbidden\r\ncontent-length: 5\r\n\r\nnever');
    socket.write('HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\n\r\n');
    socket.pipe(socket);
  });
  await rp.store.addRoute({ subdomain: 'app', target: app.target });
});

after(async () => {
  await rp.stop();
  await app.stop();
});

test('forwards the request to the target and sets the headers correctly', async () => {
  const res = await rp.request('app', {
    method: 'POST', path: '/api?q=1', body: 'hello',
    headers: { 'x-forwarded-for': '1.2.3.4', 'x-forwarded-proto': 'http', connection: 'close, x-secret', 'x-secret': '1' },
  });
  assert.equal(res.status, 200);
  const seen = JSON.parse(res.body);
  assert.equal(seen.url, '/api?q=1');
  assert.equal(seen.body, 'hello');
  assert.equal(seen.headers.host, `app.${DOMAIN}`);
  assert.equal(seen.headers['x-forwarded-for'], '1.2.3.4, 127.0.0.1');
  assert.equal(seen.headers['x-real-ip'], '1.2.3.4');
  assert.equal(seen.headers['x-forwarded-proto'], 'https');
  assert.equal(seen.headers['x-secret'], undefined);
});

test('forwards a GET body of unknown length as chunked', async () => {
  const seen = JSON.parse((await rp.request('app', { headers: { 'transfer-encoding': 'chunked' }, body: 'GET /x HTTP/1.1\r\n\r\n' })).body);
  assert.equal(seen.headers['transfer-encoding'], 'chunked');
  assert.equal(seen.body, 'GET /x HTTP/1.1\r\n\r\n');
});

test('returns 404 for an unknown host and 502 for a down target, without the internal address', async () => {
  assert.equal((await rp.request('missing')).status, 404);
  assert.equal((await rp.request('a.app')).status, 404);
  const spare = await startApp(echo);
  await rp.store.addRoute({ subdomain: 'down', target: spare.target });
  await spare.stop();
  const res = await rp.request('down');
  assert.equal(res.status, 502);
  assert.ok(!res.body.includes('127.0.0.1'));
});

test('turns internal addresses in redirects into the public address', async () => {
  assert.equal((await rp.request('app', { path: '/redirect' })).headers.location, `https://app.${DOMAIN}/next?a=1`);
  assert.equal((await rp.request('app', { path: '/elsewhere' })).headers.location, 'https://other.example/x');
  assert.deepEqual((await rp.request('app', { path: '/cookies' })).headers['set-cookie'], ['a=1', 'b=2']);
});

test('hostHeader=target rewrites the Host and Origin headers', async () => {
  await rp.store.addRoute({ subdomain: 'vite', target: app.target, hostHeader: 'target' });
  const seen = JSON.parse((await rp.request('vite', { headers: { origin: `https://vite.${DOMAIN}` } })).body);
  assert.equal(seen.headers.host, app.target);
  assert.equal(seen.headers.origin, `http://${app.target}`);
  assert.equal(seen.headers['x-forwarded-host'], `vite.${DOMAIN}`);
});

test('a response cut off halfway is also cut off for the client', async () => {
  await assert.rejects(rp.request('app', { path: '/broken' }));
});

test('password protection', async () => {
  await rp.store.addRoute({ subdomain: 'private', target: app.target, auth: { username: 'alice', password: 'topsecret' } });
  const denied = await rp.request('private');
  assert.equal(denied.status, 401);
  assert.match(denied.headers['www-authenticate'], /^Basic/);
  assert.equal((await rp.request('private', { headers: { authorization: basic('alice', 'wrong') } })).status, 401);

  const ok = await rp.request('private', { headers: { authorization: basic('alice', 'topsecret') } });
  assert.equal(ok.status, 200);
  assert.equal(JSON.parse(ok.body).headers.authorization, undefined);
  const cookie = ok.headers['set-cookie'][0].split(';')[0];

  // With the cookie, the app's own Authorization header is kept and the RProxy cookie does not reach the app.
  const own = await rp.request('private', { headers: { cookie: `x=1; ${cookie}`, authorization: 'Bearer app' } });
  assert.equal(own.status, 200);
  assert.equal(JSON.parse(own.body).headers.authorization, 'Bearer app');
  assert.equal(JSON.parse(own.body).headers.cookie, 'x=1');

  const [name, value] = cookie.split('=');
  const forged = `${name}=9999999999.${value.split('.')[1]}`;
  assert.equal((await rp.request('private', { headers: { cookie: forged } })).status, 401);
  await rp.store.updateRoute('private', { auth: { password: 'newpassword' } });
  assert.equal((await rp.request('private', { headers: { cookie } })).status, 401);
});

test('limits failed password attempts', async () => {
  await rp.store.addRoute({ subdomain: 'limited', target: app.target, auth: { password: 'topsecret' } });
  const headers = { authorization: basic('dev', 'wrong'), 'x-forwarded-for': '5.5.5.5' };
  for (let i = 0; i < 10; i++) assert.equal((await rp.request('limited', { headers })).status, 401);
  assert.equal((await rp.request('limited', { headers })).status, 429);
  assert.equal((await rp.request('limited', { headers: { ...headers, 'x-forwarded-for': '5.5.5.6' } })).status, 401);
});

function upgrade(subdomain, path = '/ws', headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({
      port: rp.ports.http, host: '127.0.0.1', path,
      headers: { host: `${subdomain}.${DOMAIN}`, connection: 'Upgrade', upgrade: 'websocket', ...headers },
    });
    req.on('upgrade', (res, socket) => resolve({ status: 101, socket }));
    req.on('response', (res) => {
      let body = '';
      res.on('data', (d) => (body += d)).on('end', () => resolve({ status: res.statusCode, body }));
    });
    req.on('error', reject);
    req.end();
  });
}

test('WebSocket works both ways and passes on rejections and password protection', async () => {
  const { socket } = await upgrade('app');
  socket.write('ping');
  assert.equal(String(await new Promise((resolve) => socket.once('data', resolve))), 'ping');
  socket.destroy();
  assert.deepEqual(await upgrade('app', '/no'), { status: 403, body: 'never' });
  assert.equal((await upgrade('private')).status, 401);
  assert.equal((await upgrade('missing')).status, 404);
});

test('turning a route off cuts open WebSockets and streams', async () => {
  await rp.store.addRoute({ subdomain: 'live', target: app.target });
  const { socket } = await upgrade('live');
  socket.on('error', () => {});
  const closed = new Promise((resolve) => socket.once('close', resolve));
  const stream = rp.request('live', { path: '/stream' });
  stream.catch(() => {});
  await sleep(50);
  await rp.store.updateRoute('live', { enabled: false });
  await closed;
  await assert.rejects(stream);
  assert.equal((await rp.request('live')).status, 404);
  assert.equal(rp.proxy.open.size, 0);
});

test('an expired route closes', async () => {
  const route = await rp.store.addRoute({ subdomain: 'timed', target: app.target, expiresIn: '1m' });
  assert.equal((await rp.request('timed')).status, 200);
  route.expiresAt = new Date(Date.now() - 1).toISOString();
  assert.equal((await rp.request('timed')).status, 404);
});

test('a target that points back does not loop', async () => {
  await rp.store.addRoute({ subdomain: 'loop', target: `127.0.0.1:${rp.ports.http}` });
  assert.equal((await rp.request('loop')).status, 508);
});

test('retries when the target closed an idle connection', async () => {
  // Answers once per connection, then resets it on the second request despite saying keep-alive.
  const server = net.createServer((socket) => {
    let served = false;
    socket.on('error', () => {});
    socket.on('data', () => {
      if (served) return socket.resetAndDestroy();
      served = true;
      socket.write('HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: keep-alive\r\n\r\nok');
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  await rp.store.addRoute({ subdomain: 'stale', target: `127.0.0.1:${server.address().port}` });
  for (let i = 0; i < 3; i++) {
    assert.equal((await rp.request('stale')).status, 200);
    await sleep(10);
  }
  rp.store.removeRoute('stale');
  rp.proxy.agents.http.destroy();
  server.close();
});
