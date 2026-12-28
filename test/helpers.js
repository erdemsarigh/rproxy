import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { defaultConfig } from '../src/config.js';
import { startServer } from '../src/server.js';
import { Store } from '../src/store.js';

export const DOMAIN = 'dev.example.com';
export const PASSWORD = 'yonetim-parolasi';

export async function startRProxy(overrides = {}) {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rproxy-test-'));
  const config = { ...defaultConfig('caddy'), domain: DOMAIN, dataDir };
  Object.assign(config.proxy, { bind: '127.0.0.1', httpPort: 0 }, overrides.proxy);
  Object.assign(config.admin, { bind: '127.0.0.1', port: 0 }, overrides.admin);
  Object.assign(config.tunnel, overrides.tunnel);
  const seed = new Store(dataDir);
  await seed.setPassword(PASSWORD);
  const token = seed.addToken('test');
  const server = await startServer(config);
  return {
    ...server,
    dataDir,
    token,
    async api(method, pathname, body, headers = { authorization: `Bearer ${token}` }) {
      const response = await fetch(`http://127.0.0.1:${server.ports.admin}${pathname}`, {
        method,
        headers: { ...(method !== 'GET' && { 'content-type': 'application/json' }), ...headers },
        body: method === 'GET' ? undefined : JSON.stringify(body ?? {}),
      });
      return { status: response.status, headers: response.headers, body: await response.json() };
    },
    request: (subdomain, options) => request(server.ports.http, `${subdomain}.${DOMAIN}`, options),
    async stop() {
      await server.close();
      fs.rmSync(dataDir, { recursive: true, force: true });
    },
  };
}

export function request(port, host, { method = 'GET', path: url = '/', headers = {}, body } = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request({ port, host: '127.0.0.1', method, path: url, headers: { host, ...headers }, agent: false }, async (res) => {
      try {
        const chunks = [];
        for await (const chunk of res) chunks.push(chunk);
        resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString() });
      } catch (err) {
        reject(err);
      }
    });
    req.on('error', reject);
    req.end(body);
  });
}

export async function startApp(handler) {
  const server = http.createServer(handler);
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  return {
    server,
    port,
    target: `127.0.0.1:${port}`,
    stop: () => new Promise((resolve) => {
      server.close(resolve);
      server.closeAllConnections();
    }),
  };
}

/** Gelen isteği JSON olarak geri yansıtır. */
export async function echo(req, res) {
  let body = '';
  for await (const chunk of req) body += chunk;
  res.setHeader('content-type', 'application/json');
  res.end(JSON.stringify({ method: req.method, url: req.url, headers: req.headers, body }));
}

export const basic = (user, password) => `Basic ${Buffer.from(`${user}:${password}`).toString('base64')}`;
