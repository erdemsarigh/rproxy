import http from 'node:http';
import http2 from 'node:http2';
import { createAdmin } from './admin.js';
import { CertificateManager } from './certs.js';
import { Proxy } from './proxy.js';
import { Store } from './store.js';
import { UserError } from './validate.js';

// No request time limit, so that large uploads and long responses are not cut off. The header timeout still applies.
const HTTP_OPTIONS = { requestTimeout: 0, headersTimeout: 30_000, keepAliveTimeout: 150_000 };

export async function startServer(config) {
  const store = new Store(config.dataDir);
  if (!store.state.passwordHash) throw new UserError('No admin password is set. Run "rproxy init" first.');
  const proxy = new Proxy({ config, store });
  const servers = [];
  const listen = async (server, port, bind) => {
    server.on('clientError', (_err, socket) => socket.destroy());
    await new Promise((resolve, reject) => {
      server.once('error', (err) => reject(listenError(err, port)));
      server.listen(port, bind, resolve);
    });
    servers.push(server);
    return server.address().port;
  };

  const ports = {};
  let certs = null;
  try {
    if (config.mode === 'caddy') {
      const server = http.createServer(HTTP_OPTIONS, proxy.handleRequest).on('upgrade', proxy.handleUpgrade);
      ports.http = await listen(server, config.proxy.httpPort, config.proxy.bind);
    } else {
      const secure = http2.createSecureServer({ allowHTTP1: true, minVersion: 'TLSv1.2', ...HTTP_OPTIONS });
      secure.on('request', proxy.handleRequest).on('upgrade', proxy.handleUpgrade);
      // Until the certificate arrives the port is open, but handshakes fail.
      ports.https = await listen(secure, config.proxy.httpsPort, config.proxy.bind);
      ports.http = await listen(http.createServer(redirectToHttps(config, ports)), config.proxy.httpPort, config.proxy.bind);
      certs = new CertificateManager(config);
      certs.on('certificate', ({ key, cert }) => secure.setSecureContext({ key, cert, minVersion: 'TLSv1.2' }));
    }
    const admin = http.createServer(createAdmin({ config, store, proxy, certs }));
    ports.admin = await listen(admin, config.admin.port, config.admin.bind);
  } catch (err) {
    proxy.close();
    for (const server of servers) server.close();
    throw err;
  }
  certs?.start();

  return {
    store,
    proxy,
    certs,
    ports,
    async close() {
      certs?.stop();
      proxy.close();
      await Promise.all(servers.map((server) => new Promise((resolve) => {
        server.close(resolve);
        server.closeAllConnections?.();
      })));
    },
  };
}

function redirectToHttps(config, ports) {
  const suffix = `.${config.domain}`;
  return (req, res) => {
    const host = String(req.headers.host ?? '').toLowerCase().replace(/:\d+$/, '');
    if (!host.endsWith(suffix) || !/^[a-z0-9.-]+$/.test(host)) return res.writeHead(404).end();
    const port = ports.https === 443 ? '' : `:${ports.https}`;
    res.writeHead(308, { location: `https://${host}${port}${req.url.startsWith('/') ? req.url : '/'}` }).end();
  };
}

function listenError(err, port) {
  if (err.code === 'EADDRINUSE') {
    return new UserError(`Port ${port} is in use. If Caddy uses 443, set "mode": "caddy" in config.json.`);
  }
  if (err.code === 'EACCES') return new UserError(`No permission to open port ${port}. See the systemd setup in the README.`);
  return err;
}
