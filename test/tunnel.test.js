import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { once } from 'node:events';
import { setTimeout as sleep } from 'node:timers/promises';
import { DOMAIN, basic, echo, request, startApp, startRProxy } from './helpers.js';

// RPROXY_CLIENT=client/dist ile, npm'e giden derlenmiş paket sınanır.
const CLIENT = new URL(`../${process.env.RPROXY_CLIENT || 'client'}/`, import.meta.url);
const { Tunnel, getAccount, openTunnel } = await import(new URL('src/tunnel.js', CLIENT));
const { parseTarget } = await import(new URL('src/cli.js', CLIENT));

const BIG = crypto.randomBytes(5 * 1024 * 1024);
// Node'un test koşucusu, alt süreç çıktısı sonuçlarla karışınca ara sıra çöküyor ("Unable to deserialize").
console.log = console.warn = () => {};
let rp;
let app;
let front;
let server;
const opened = [];
// İstemci cihaz kimliğini buraya yazar; geliştiricinin kendi ayarına dokunulmaz.
const configHome = fs.mkdtempSync(path.join(os.tmpdir(), 'rproxy-app-'));

before(async () => {
  rp = await startRProxy({ tunnel: { enabled: true, freeTunnels: 4, maxNames: 2 } });
  app = await startApp(async (req, res) => {
    if (req.url === '/big') return res.end(BIG);
    if (req.url === '/stream') return res.write('ilk');
    if (req.url === '/broken') {
      res.writeHead(200, { 'content-length': 100 });
      res.write('yarım');
      return setTimeout(() => res.destroy(), 20);
    }
    if (req.url === '/hash') {
      const hash = crypto.createHash('sha256');
      for await (const chunk of req) hash.update(chunk);
      return res.end(hash.digest('hex'));
    }
    return echo(req, res);
  });
  app.server.on('upgrade', (req, socket) => {
    socket.on('error', () => {});
    socket.write('HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\n\r\n');
    socket.pipe(socket);
  });
  // tunnel.<alan> adını çözmek yerine Host başlığını değiştiren küçük bir ön sunucu.
  front = http.createServer((req, res) => {
    req.headers.host = `tunnel.${DOMAIN}`;
    req.pipe(http.request({ port: rp.ports.http, path: req.url, headers: req.headers }, (r) => {
      res.writeHead(r.statusCode, r.headers);
      r.pipe(res);
    }));
  });
  front.on('upgrade', (req, socket) => {
    const headers = { ...req.headers, host: `tunnel.${DOMAIN}` };
    const up = http.request({ port: rp.ports.http, path: req.url, headers, agent: false });
    socket.on('error', () => {});
    up.on('upgrade', (r, conn, head) => {
      conn.on('error', () => {});
      socket.write(`HTTP/1.1 101 X\r\n${Object.entries(r.headers).map(([k, v]) => `${k}: ${v}\r\n`).join('')}\r\n`);
      socket.write(head);
      conn.pipe(socket).pipe(conn);
      socket.on('close', () => conn.destroy());
      conn.on('close', () => socket.destroy());
      front.links.add(socket);
    });
    up.on('response', (r) => {
      socket.write(`HTTP/1.1 ${r.statusCode} X\r\nconnection: close\r\n\r\n`);
      r.pipe(socket);
    });
    up.end();
  });
  front.links = new Set();
  await new Promise((resolve) => front.listen(0, '127.0.0.1', resolve));
  server = `http://127.0.0.1:${front.address().port}`;
});

after(async () => {
  for (const t of opened) t.close();
  await rp.stop();
  await app.stop();
  fs.rmSync(configHome, { recursive: true });
  front.close();
  front.closeAllConnections();
});

async function open(options = {}) {
  const tunnel = await openTunnel({ port: app.port, server, ...options });
  opened.push(tunnel);
  return tunnel;
}
const sub = (tunnel) => new URL(tunnel.url).hostname.split('.')[0];
async function closeAll() {
  for (const t of opened.splice(0)) t.close();
  while (rp.tunnels.active.size) await sleep(5);
}
const rejects = (promise, code) => assert.rejects(promise, (err) => err.code === code || assert.fail(`${err.code}: ${err.message}`));

test('üyeliksiz tünel atanan adreste yayınlanır', async () => {
  const tunnel = await open();
  assert.match(tunnel.url, /^https:\/\/[a-z][a-z2-9]{9}\.dev\.example\.com$/);
  const seen = JSON.parse((await rp.request(sub(tunnel), { method: 'POST', path: '/a?b=1', body: 'merhaba', headers: { 'x-forwarded-for': '1.2.3.4' } })).body);
  assert.equal(seen.url, '/a?b=1');
  assert.equal(seen.body, 'merhaba');
  assert.equal(seen.headers.host, new URL(tunnel.url).host);
  assert.equal(seen.headers['x-real-ip'], '1.2.3.4');
  await closeAll();
  assert.equal((await rp.request(sub(tunnel))).status, 404);
});

test('büyük gövde iki yönde, eşzamanlı istekler ve yarım yanıt', async () => {
  const name = sub(await open());
  const digest = crypto.createHash('sha256').update(BIG).digest('hex');
  assert.equal((await rp.request(name, { method: 'POST', path: '/hash', body: BIG })).body, digest);
  const down = await fetchBuffer(name, '/big');
  assert.ok(down.equals(BIG));
  const many = await Promise.all(Array.from({ length: 300 }, (_, i) => rp.request(name, { path: `/${i}` })));
  many.forEach((res, i) => assert.equal(JSON.parse(res.body).url, `/${i}`));
  await assert.rejects(rp.request(name, { path: '/broken' }));
  await closeAll();
});

test('okumayan ziyaretçi diğerlerini bekletmez', async () => {
  const name = sub(await open());
  const stuck = await Promise.all(Array.from({ length: 12 }, () => new Promise((resolve) => {
    http.get({ port: rp.ports.http, path: '/big', headers: { host: `${name}.${DOMAIN}` }, agent: false }, resolve);
  })));
  assert.equal((await rp.request(name, { path: '/x' })).status, 200);
  for (const res of stuck) res.destroy();
  await closeAll();
});

test('kullanıcı adı ve parola', async () => {
  const tunnel = await open({ username: 'erdem', password: 'gizli123' });
  const name = sub(tunnel);
  assert.equal((await rp.request(name)).status, 401);
  assert.equal((await rp.request(name, { headers: { authorization: basic('erdem', 'yanlis1') } })).status, 401);
  assert.equal((await rp.request(name, { headers: { authorization: basic('dev', 'gizli123') } })).status, 401);
  const ok = await rp.request(name, { headers: { authorization: basic('erdem', 'gizli123') } });
  assert.equal(ok.status, 200);
  assert.equal(JSON.parse(ok.body).headers.authorization, undefined);
  const cookie = ok.headers['set-cookie'][0].split(';')[0];
  // Bağlantı kopunca adres de ziyaretçinin çerezi de geçerli kalır.
  const back = once(tunnel, 'connected');
  for (const link of front.links) link.destroy();
  const [{ url }] = await back;
  assert.equal(new URL(url).hostname.split('.')[0], name);
  assert.equal((await rp.request(name, { headers: { cookie } })).status, 200);
  await closeAll();
  assert.throws(() => new Tunnel({ port: 1, password: 'kisa' }), { code: 'short_password' });
  assert.throws(() => new Tunnel({ port: 1, username: 'a' }), { code: 'no_password' });
});

test('WebSocket iki yönde geçer, tünel kapanınca kesilir', async () => {
  const tunnel = await open();
  const socket = await upgrade(sub(tunnel));
  socket.write('selam');
  assert.equal(String((await once(socket, 'data'))[0]), 'selam');
  const closed = once(socket, 'close');
  await closeAll();
  await closed;
});

test('yerel uygulama kapalıysa 502', async () => {
  const tunnel = await open({ port: 1 });
  const failed = once(tunnel, 'local-error');
  assert.equal((await rp.request(sub(tunnel))).status, 502);
  assert.equal((await failed)[0].code, 'ECONNREFUSED');
  assert.equal((await rp.request(sub(tunnel), { method: 'POST', body: BIG })).status, 502);
  await closeAll();
});

test('ad yalnızca paralı üyeye açık', async () => {
  await rejects(open({ name: 'demo' }), 'paid_only');
  await rejects(open({ name: 'demo', key: 'rpx_yok' }), 'bad_key');
  const free = (await rp.api('POST', '/api/members', { email: 'free@example.com' })).body;
  await rejects(open({ name: 'demo', key: free.key }), 'paid_only');
  const paid = (await rp.api('POST', '/api/members', { email: 'Paid@example.com', paidFor: '30d' })).body;
  const other = (await rp.api('POST', '/api/members', { email: 'other@example.com', paid: true })).body;

  const tunnel = await open({ name: 'Demo', key: paid.key });
  assert.equal(tunnel.url, `https://demo.${DOMAIN}`);
  await rejects(open({ name: 'demo', key: paid.key }), 'name_in_use');
  await rejects(open({ name: 'demo', key: other.key }), 'name_taken');
  await rejects(open({ name: 'www', key: paid.key }), 'name_reserved');
  await rejects(open({ name: 'a.b', key: paid.key }), 'bad_name');
  await rp.store.addRoute({ subdomain: 'sabit', target: app.target });
  await rejects(open({ name: 'sabit', key: paid.key }), 'name_taken');
  await open({ name: 'ikinci', key: paid.key });
  await rejects(open({ name: 'ucuncu', key: paid.key }), 'too_many_names');

  const account = await getAccount(paid.key, server);
  assert.deepEqual([account.email, account.paid, account.names], ['paid@example.com', true, ['demo', 'ikinci']]);
  const listed = (await rp.api('GET', '/api/members')).body;
  assert.ok(!JSON.stringify(listed).includes('keyHash'));

  // Üyelik bitince adlı tünel kapanır; ad sahibinde kalır.
  const ended = once(tunnel, 'closed');
  await rp.api('PATCH', `/api/members/${encodeURIComponent('paid@example.com')}`, { paid: false });
  assert.equal((await ended)[0].code, 'paid_only');
  await rejects(open({ name: 'demo', key: other.key }), 'name_taken');
  await closeAll();
  await rp.api('DELETE', '/api/members/paid@example.com');
  assert.equal((await open({ name: 'demo', key: other.key })).url, `https://demo.${DOMAIN}`);
  await closeAll();
});

test('adres başına sınır, yönetici kapatması ve engel', async () => {
  const tunnels = [];
  for (let i = 0; i < 4; i++) tunnels.push(await open());
  await rejects(open(), 'too_many_tunnels');
  const list = (await rp.api('GET', '/api/tunnels')).body;
  assert.equal(list.length, 4);
  let ended = once(tunnels[0], 'closed');
  assert.equal((await rp.api('DELETE', `/api/tunnels/${sub(tunnels[0])}`)).status, 200);
  assert.equal((await ended)[0].code, 'closed');
  ended = Promise.all(tunnels.slice(1).map((tunnel) => once(tunnel, 'closed')));
  await rp.api('DELETE', `/api/tunnels/${sub(tunnels[1])}`, { block: true });
  assert.ok((await ended).every(([err]) => err.code === 'blocked'));
  await rejects(open(), 'blocked');
  const [ip] = (await rp.api('GET', '/api/blocked')).body;
  assert.equal((await rp.api('DELETE', `/api/blocked/${encodeURIComponent(ip)}`)).status, 200);
  await open();
  await closeAll();
});

test('sahte sürdürme anahtarı başkasının adresini vermez', async () => {
  const victim = await open();
  const attacker = new Tunnel({ port: app.port, server });
  attacker.options.resume = { subdomain: sub(victim), token: 'x'.repeat(43) };
  opened.push(attacker);
  await attacker.start();
  assert.notEqual(attacker.url, victim.url);
  assert.equal((await rp.request(sub(victim))).status, 200);
  await closeAll();
});

test('cihaza atanan adresler değişmez', async () => {
  const device = 'cihaz-kimligi-aaaa';
  const names = [sub(await open({ device })), sub(await open({ device }))];
  assert.notEqual(names[0], names[1]);
  assert.ok(!names.includes(sub(await open({ device: 'cihaz-kimligi-bbbb' }))));
  await closeAll();
  assert.equal(sub(await open({ device })), names[0]);
  await closeAll();
});

test('aylık istek ve veri sınırı', async () => {
  const limited = async (tunnel, run) => {
    const own = await startRProxy({ tunnel: { enabled: true, ...tunnel } });
    const saved = rp;
    rp = own;
    try {
      await run();
    } finally {
      await closeAll();
      rp = saved;
      await own.stop();
    }
  };
  await limited({ freeRequests: 3 }, async () => {
    const tunnel = await openTunnel({ port: app.port, server, device: 'cihaz-kimligi-aaaa' });
    const ended = once(tunnel, 'closed');
    for (const status of [200, 200, 200, 403]) assert.equal((await rp.request(sub(tunnel))).status, status);
    assert.equal((await ended)[0].code, 'quota_exceeded');
    // Yeni kimlik aynı IP'den yeni hak vermez.
    await rejects(open({ device: 'cihaz-kimligi-bbbb' }), 'quota_exceeded');
    // Paralı üyede sınır yok; hakkı bitince ücretsiz plana iner.
    const { key } = (await rp.api('POST', '/api/members', { email: 'paid@example.com', paid: true })).body;
    const member = await open({ key });
    for (let i = 0; i < 5; i++) assert.equal((await rp.request(sub(member))).status, 200);
    const over = once(member, 'closed');
    await rp.api('PATCH', '/api/members/paid@example.com', { paid: false });
    assert.equal((await over)[0].code, 'quota_exceeded');
  });
  await limited({ freeBytes: 1_000_000 }, async () => {
    const tunnel = await open();
    const ended = once(tunnel, 'closed');
    await fetchBuffer(sub(tunnel), '/big');
    assert.equal((await rp.request(sub(tunnel))).status, 403);
    assert.equal((await ended)[0].code, 'quota_exceeded');
  });
});

test('tarayıcıya uyarı sayfası', async () => {
  const name = sub(await open());
  const browser = { 'user-agent': 'Mozilla/5.0 (X11; Linux x86_64) Chrome/140', accept: 'text/html,*/*' };
  const get = async (headers) => (await rp.request(name, { headers })).body;
  assert.match(await get({ ...browser, 'accept-language': 'tr-TR,en' }), /Siteye git/);
  assert.match(await get(browser), /Visit site/);
  for (const extra of [{ 'user-agent': 'curl/8' }, { 'sec-fetch-mode': 'cors' }, { 'rproxy-skip-browser-warning': '1' }]) {
    assert.equal(JSON.parse(await get({ ...browser, ...extra })).url, '/');
  }
  assert.equal(JSON.parse(await get({ ...browser, cookie: 'a=1; __Host-rproxy-visit=1' })).headers.cookie, 'a=1');
  await closeAll();
});

test('sertifika uç noktası ve kapalı tünel', async () => {
  assert.equal((await fetch(`http://127.0.0.1:${rp.ports.admin}/api/caddy-cert`)).status, 204);
  const proxied = await fetch(`http://127.0.0.1:${rp.ports.admin}/api/caddy-cert`, { headers: { 'x-rproxy-hop': '1' } });
  assert.equal(proxied.status, 403);
  assert.equal((await fetch(`http://127.0.0.1:${rp.ports.admin}/api/tls-check?domain=tunnel.${DOMAIN}`)).status, 200);
  const plain = await startRProxy();
  assert.equal((await request(plain.ports.http, `tunnel.${DOMAIN}`)).status, 404);
  assert.equal((await plain.api('GET', '/api/tunnels')).status, 404);
  await plain.stop();
});

test('öldürülen istemcinin adı hemen boşalır', async () => {
  const child = spawn(process.execPath, [new URL('bin/rproxy-app.js', CLIENT).pathname, String(app.port)], {
    env: { ...process.env, RPROXY_SERVER: server, RPROXY_KEY: '', XDG_CONFIG_HOME: configHome },
  });
  while (!rp.tunnels.active.size) await sleep(10);
  const [name] = rp.tunnels.active.keys();
  const socket = await upgrade(name);
  child.kill('SIGKILL');
  await once(socket, 'close');
  const deadline = Date.now() + 3_000;
  while (rp.tunnels.active.size && Date.now() < deadline) await sleep(10);
  assert.equal(rp.tunnels.active.size, 0);
});

test('bozuk istemci sunucuyu düşürmez', async () => {
  const hello = Buffer.from(JSON.stringify({ version: 1, nonce: 'n'.repeat(32), port: 3000 })).toString('base64url');
  const head = (value) => `GET / HTTP/1.1\r\nhost: tunnel.${DOMAIN}\r\nconnection: Upgrade\r\nupgrade: rproxy-tunnel\r\nx-rproxy-tunnel: ${value}\r\n\r\n`;
  const junk = crypto.randomBytes(100_000);
  for (const first of [head('x'), head(hello), `${head(hello)}erken veri`]) {
    const socket = net.connect(rp.ports.http, '127.0.0.1');
    socket.on('error', () => {});
    const closed = once(socket, 'close');
    socket.write(first);
    socket.once('data', () => socket.write(junk));
    socket.resume();
    await closed;
  }
  while (rp.tunnels.active.size) await sleep(5);
  assert.equal(JSON.parse((await request(rp.ports.http, `tunnel.${DOMAIN}`)).body).error !== undefined, true);
});

test('istemci hedef biçimleri', () => {
  assert.deepEqual(parseTarget('3000'), { protocol: 'http', host: 'localhost', port: 3000 });
  assert.deepEqual(parseTarget('https://[::1]:8443'), { protocol: 'https', host: '::1', port: 8443 });
  for (const bad of ['0', '70000', 'abc', 'a/b:1', 'ftp://a:1']) assert.throws(() => parseTarget(bad), undefined, bad);
});

function upgrade(name) {
  return new Promise((resolve, reject) => {
    const headers = { host: `${name}.${DOMAIN}`, connection: 'Upgrade', upgrade: 'websocket' };
    http.request({ port: rp.ports.http, headers, agent: false }).on('upgrade', (_res, s) => resolve(s.on('error', () => {}))).on('error', reject).end();
  });
}

function fetchBuffer(name, path) {
  return new Promise((resolve, reject) => {
    http.get({ port: rp.ports.http, path, headers: { host: `${name}.${DOMAIN}` }, agent: false }, async (res) => {
      const chunks = [];
      for await (const chunk of res) chunks.push(chunk);
      resolve(Buffer.concat(chunks));
    }).on('error', reject);
  });
}
