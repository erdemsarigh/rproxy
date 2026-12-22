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
      res.write('ilk');
      return;
    }
    if (req.url === '/broken') {
      res.writeHead(200, { 'content-length': 100 });
      res.write('yarım');
      return setTimeout(() => res.destroy(), 20);
    }
    return echo(req, res);
  });
  app.server.on('upgrade', (req, socket) => {
    socket.on('error', () => {});
    if (req.url === '/no') return socket.end('HTTP/1.1 403 Forbidden\r\ncontent-length: 5\r\n\r\nhayir');
    socket.write('HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\n\r\n');
    socket.pipe(socket);
  });
  await rp.store.addRoute({ subdomain: 'app', target: app.target });
});

after(async () => {
  await rp.stop();
  await app.stop();
});

test('isteği hedefe iletir ve başlıkları doğru kurar', async () => {
  const res = await rp.request('app', {
    method: 'POST', path: '/api?q=1', body: 'merhaba',
    headers: { 'x-forwarded-for': '1.2.3.4', 'x-forwarded-proto': 'http', connection: 'close, x-gizli', 'x-gizli': '1' },
  });
  assert.equal(res.status, 200);
  const seen = JSON.parse(res.body);
  assert.equal(seen.url, '/api?q=1');
  assert.equal(seen.body, 'merhaba');
  assert.equal(seen.headers.host, `app.${DOMAIN}`);
  assert.equal(seen.headers['x-forwarded-for'], '1.2.3.4, 127.0.0.1');
  assert.equal(seen.headers['x-real-ip'], '1.2.3.4');
  assert.equal(seen.headers['x-forwarded-proto'], 'https');
  assert.equal(seen.headers['x-gizli'], undefined);
});

test('uzunluğu bilinmeyen GET gövdesi chunked iletilir', async () => {
  const seen = JSON.parse((await rp.request('app', { headers: { 'transfer-encoding': 'chunked' }, body: 'GET /x HTTP/1.1\r\n\r\n' })).body);
  assert.equal(seen.headers['transfer-encoding'], 'chunked');
  assert.equal(seen.body, 'GET /x HTTP/1.1\r\n\r\n');
});

test('bilinmeyen host 404, kapalı hedef 502 döner ve iç adresi göstermez', async () => {
  assert.equal((await rp.request('yok')).status, 404);
  assert.equal((await rp.request('a.app')).status, 404);
  const spare = await startApp(echo);
  await rp.store.addRoute({ subdomain: 'olu', target: spare.target });
  await spare.stop();
  const res = await rp.request('olu');
  assert.equal(res.status, 502);
  assert.ok(!res.body.includes('127.0.0.1'));
});

test('yönlendirmelerdeki iç adresi genel adrese çevirir', async () => {
  assert.equal((await rp.request('app', { path: '/redirect' })).headers.location, `https://app.${DOMAIN}/next?a=1`);
  assert.equal((await rp.request('app', { path: '/elsewhere' })).headers.location, 'https://other.example/x');
  assert.deepEqual((await rp.request('app', { path: '/cookies' })).headers['set-cookie'], ['a=1', 'b=2']);
});

test('hostHeader=target Host ve Origin başlığını değiştirir', async () => {
  await rp.store.addRoute({ subdomain: 'vite', target: app.target, hostHeader: 'target' });
  const seen = JSON.parse((await rp.request('vite', { headers: { origin: `https://vite.${DOMAIN}` } })).body);
  assert.equal(seen.headers.host, app.target);
  assert.equal(seen.headers.origin, `http://${app.target}`);
  assert.equal(seen.headers['x-forwarded-host'], `vite.${DOMAIN}`);
});

test('yarıda kopan yanıt istemciye de kopuk yansır', async () => {
  await assert.rejects(rp.request('app', { path: '/broken' }));
});

test('parola koruması', async () => {
  await rp.store.addRoute({ subdomain: 'gizli', target: app.target, auth: { username: 'erdem', password: 'cokgizli' } });
  const denied = await rp.request('gizli');
  assert.equal(denied.status, 401);
  assert.match(denied.headers['www-authenticate'], /^Basic/);
  assert.equal((await rp.request('gizli', { headers: { authorization: basic('erdem', 'yanlis') } })).status, 401);

  const ok = await rp.request('gizli', { headers: { authorization: basic('erdem', 'cokgizli') } });
  assert.equal(ok.status, 200);
  assert.equal(JSON.parse(ok.body).headers.authorization, undefined);
  const cookie = ok.headers['set-cookie'][0].split(';')[0];

  // Çerez varken uygulamanın kendi Authorization başlığı korunur, RProxy çerezi uygulamaya gitmez.
  const own = await rp.request('gizli', { headers: { cookie: `x=1; ${cookie}`, authorization: 'Bearer uygulama' } });
  assert.equal(own.status, 200);
  assert.equal(JSON.parse(own.body).headers.authorization, 'Bearer uygulama');
  assert.equal(JSON.parse(own.body).headers.cookie, 'x=1');

  const [name, value] = cookie.split('=');
  const forged = `${name}=9999999999.${value.split('.')[1]}`;
  assert.equal((await rp.request('gizli', { headers: { cookie: forged } })).status, 401);
  await rp.store.updateRoute('gizli', { auth: { password: 'yeniparola' } });
  assert.equal((await rp.request('gizli', { headers: { cookie } })).status, 401);
});

test('hatalı parola denemeleri sınırlanır', async () => {
  await rp.store.addRoute({ subdomain: 'sinir', target: app.target, auth: { password: 'cokgizli' } });
  const headers = { authorization: basic('dev', 'yanlis'), 'x-forwarded-for': '5.5.5.5' };
  for (let i = 0; i < 10; i++) assert.equal((await rp.request('sinir', { headers })).status, 401);
  assert.equal((await rp.request('sinir', { headers })).status, 429);
  assert.equal((await rp.request('sinir', { headers: { ...headers, 'x-forwarded-for': '5.5.5.6' } })).status, 401);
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

test('WebSocket iki yönlü çalışır, reddi ve parola korumasını aktarır', async () => {
  const { socket } = await upgrade('app');
  socket.write('ping');
  assert.equal(String(await new Promise((resolve) => socket.once('data', resolve))), 'ping');
  socket.destroy();
  assert.deepEqual(await upgrade('app', '/no'), { status: 403, body: 'hayir' });
  assert.equal((await upgrade('gizli')).status, 401);
  assert.equal((await upgrade('yok')).status, 404);
});

test('yayın kapatılınca açık WebSocket ve akış kesilir', async () => {
  await rp.store.addRoute({ subdomain: 'canli', target: app.target });
  const { socket } = await upgrade('canli');
  socket.on('error', () => {});
  const closed = new Promise((resolve) => socket.once('close', resolve));
  const stream = rp.request('canli', { path: '/stream' });
  stream.catch(() => {});
  await sleep(50);
  await rp.store.updateRoute('canli', { enabled: false });
  await closed;
  await assert.rejects(stream);
  assert.equal((await rp.request('canli')).status, 404);
  assert.equal(rp.proxy.open.size, 0);
});

test('süresi dolan yayın kapanır', async () => {
  const route = await rp.store.addRoute({ subdomain: 'sureli', target: app.target, expiresIn: '1m' });
  assert.equal((await rp.request('sureli')).status, 200);
  route.expiresAt = new Date(Date.now() - 1).toISOString();
  assert.equal((await rp.request('sureli')).status, 404);
});

test('kendine dönen hedef döngüye girmez', async () => {
  await rp.store.addRoute({ subdomain: 'dongu', target: `127.0.0.1:${rp.ports.http}` });
  assert.equal((await rp.request('dongu')).status, 508);
});

test('hedefin kapattığı boştaki bağlantıda istek yenilenir', async () => {
  // Her bağlantıda tek yanıt verip, keep-alive demesine rağmen ikinci istekte bağlantıyı sıfırlar.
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
  await rp.store.addRoute({ subdomain: 'eski', target: `127.0.0.1:${server.address().port}` });
  for (let i = 0; i < 3; i++) {
    assert.equal((await rp.request('eski')).status, 200);
    await sleep(10);
  }
  rp.store.removeRoute('eski');
  rp.proxy.agents.http.destroy();
  server.close();
});
