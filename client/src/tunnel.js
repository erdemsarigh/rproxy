import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import http from 'node:http';
import http2 from 'node:http2';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import { promisify } from 'node:util';

export const DEFAULT_SERVER = 'https://tunnel.rproxy.app';

// Protokolün açıklaması sunucuda: src/tunnels.js
const PROTOCOL = 'rproxy-tunnel';
const VERSION = 1;
const HEADER = 'x-rproxy-tunnel';
const HANDSHAKE_TIMEOUT_MS = 15_000;
const LOCAL_CONNECT_TIMEOUT_MS = 5_000;
const PING_EVERY_MS = 20_000;
const PING_TIMEOUT_MS = 15_000;
const RETRY_MS = [1_000, 2_000, 5_000, 10_000, 30_000];
const WINDOW = 1024 * 1024;

const scrypt = promisify(crypto.scrypt);

/** Sunucunun yanıtladığı veya kullanıcının düzeltmesi gereken hata; yeniden denemek işe yaramaz. */
export class TunnelError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

/**
 * Yerel bir portu yayınlar. İlk bağlantı kurulunca Tunnel döner.
 *
 *   const tunnel = await openTunnel({ port: 3000, username: 'erdem', password: 'gizli123' });
 *   console.log(tunnel.url);
 *   tunnel.close();
 *
 * Aynı "device" değeriyle (16-64 karakter: harf, rakam, - ve _) hep aynı adres verilir; verilmezse adres her süreçte değişir.
 *
 * Seçenekler: port, host ("localhost"), protocol ("http" | "https"), name, key, device, username, password,
 * hostHeader ("preserve" | "target"), server.
 */
export async function openTunnel(options) {
  const tunnel = new Tunnel(options);
  await tunnel.start();
  return tunnel;
}

/** Olaylar: "connected" ({url, plan}), "disconnected", "connection" (ziyaretçi bağlantısı), "local-error" (Error), "closed" (TunnelError | null). */
export class Tunnel extends EventEmitter {
  constructor({ port, host = 'localhost', protocol = 'http', name, key, device, username, password, hostHeader, server = DEFAULT_SERVER }) {
    super();
    if (!Number.isInteger(port) || port < 1 || port > 65535) throw new TunnelError('bad_port', `Invalid port: ${port}`);
    if (password !== undefined && String(password).length < 6) throw new TunnelError('short_password', 'Password must be at least 6 characters');
    if (username !== undefined && password === undefined) throw new TunnelError('no_password', 'A username needs a password');
    if (username !== undefined && !/^[^:]{1,100}$/.test(username)) throw new TunnelError('bad_username', 'Username cannot be empty or contain ":"');
    this.target = { port, host, protocol };
    this.server = new URL(server);
    this.key = key;
    this.credentials = password === undefined ? null : { username: username ?? 'dev', password: String(password) };
    // nonce süreç boyunca sabit: yeniden bağlanınca aynı adresi almamızı sağlar.
    this.options = { version: VERSION, nonce: crypto.randomBytes(24).toString('base64url'), port, name, hostHeader, device };
    this.url = null;
    this.closed = false;
  }

  async start() {
    if (this.credentials) {
      const { username, password } = this.credentials;
      this.options.auth = { username, passwordHash: await hashPassword(password) };
      this.credentials = null;
    }
    await this.#connect();
  }

  close() {
    this.#finish(null);
  }

  #finish(error) {
    if (this.closed) return;
    this.closed = true;
    clearTimeout(this.retryTimer);
    this.kill?.();
    this.emit('closed', error);
  }

  async #connect() {
    const { socket, info } = await handshake(this.server, this.options, this.key);
    if (this.closed) return socket.destroy();
    this.url = info.url;
    this.options.resume = { subdomain: info.subdomain, token: info.resume };
    this.#serve(socket);
    this.emit('connected', { url: info.url, plan: info.plan });
  }

  /** Bağlantıyı biz açtık ama HTTP/2'de sunucu tarafıyız: ziyaretçi akışlarını karşı taraf başlatır. */
  #serve(socket) {
    const session = http2.performServerHandshake(socket, {
      settings: { initialWindowSize: WINDOW, maxConcurrentStreams: 1_000 },
      maxSessionMemory: 64,
    });
    // session.destroy() tek başına karşı tarafın kapatmasını bekler; açık WebSocket varken bu hiç olmayabilir.
    // Bir tur beklenir: Node, soketteki birikmiş veriyi işlemeden kapatılan oturumda çöküyor.
    const kill = () => setImmediate(() => {
      session.destroy();
      socket.destroy();
    });
    this.kill = kill;
    socket.on('close', () => session.destroy());
    session.setLocalWindowSize?.(8 * WINDOW);

    let endReason = null;
    const ping = setInterval(() => {
      const timeout = setTimeout(kill, PING_TIMEOUT_MS);
      if (session.destroyed || !session.ping(() => clearTimeout(timeout))) clearTimeout(timeout);
    }, PING_EVERY_MS);
    session.on('error', () => {});
    // Sunucu gidiyorsa açık akışları bekleme.
    session.on('goaway', kill);
    session.on('stream', (stream, headers) => {
      if (headers[':method'] === 'CONNECT') return this.#visitor(stream);
      stream.on('error', () => {});
      if (headers[':path'] !== '/closed') return stream.close();
      // Sunucu tüneli bilerek kapatıyor; yeniden bağlanma.
      endReason = headers['x-rproxy-reason'] ?? 'closed';
      stream.on('close', kill);
      stream.respond({ ':status': 200 }, { endStream: true });
    });
    session.on('close', () => {
      clearInterval(ping);
      socket.destroy();
      if (this.closed) return;
      if (endReason) return this.#finish(new TunnelError(endReason, `Closed by the server: ${endReason}`));
      this.emit('disconnected');
      this.#retry(0);
    });
  }

  #retry(attempt) {
    if (this.closed) return;
    const delay = RETRY_MS[Math.min(attempt, RETRY_MS.length - 1)];
    // Sunucu yeniden başladığında bütün istemciler aynı anda gelmesin.
    this.retryTimer = setTimeout(() => {
      this.#connect().catch((err) => {
        // Sınır ve doluluk geçici olabilir; diğer retler kalıcıdır.
        if (err instanceof TunnelError && !['server_full', 'too_many_tunnels', 'unreachable'].includes(err.code)) this.#finish(err);
        else this.#retry(attempt + 1);
      });
    }, delay * (0.7 + Math.random() * 0.6));
  }

  /** Akışta ne istendiğine bakılmaz: hedef her zaman bu tarafta seçilen adrestir. */
  #visitor(stream) {
    stream.on('error', () => {});
    this.emit('connection');
    const { host, port, protocol } = this.target;
    const secure = protocol === 'https';
    // Yerel sertifika çoğunlukla kendinden imzalıdır.
    const local = secure
      ? tls.connect({ host, port, rejectUnauthorized: false, servername: net.isIP(host) ? '' : host, ALPNProtocols: ['http/1.1'] })
      : net.connect({ host, port });
    local.setNoDelay(true);
    const timer = setTimeout(() => local.destroy(new Error('timeout')), LOCAL_CONNECT_TIMEOUT_MS);
    let connected = false;
    local.once(secure ? 'secureConnect' : 'connect', () => {
      clearTimeout(timer);
      connected = true;
      if (stream.destroyed) return local.destroy();
      stream.respond({ ':status': 200 });
      stream.pipe(local);
      local.pipe(stream);
    });
    local.on('error', (err) => {
      clearTimeout(timer);
      if (connected) return stream.destroy();
      this.emit('local-error', err);
      if (!stream.destroyed && !stream.headersSent) {
        stream.respond({ ':status': 502 }, { endStream: true });
        stream.resume();
      }
    });
    local.on('close', () => {
      clearTimeout(timer);
      // Yarım kalan yanıt tam sanılmasın.
      if (connected && !local.readableEnded) stream.destroy();
    });
    stream.on('close', () => local.destroy());
  }
}

/** Üyelik anahtarını sorgular: { email, paid, paidUntil, names, plan }. */
export async function getAccount(key, server = DEFAULT_SERVER) {
  let response;
  try {
    response = await fetch(new URL('/account', server), { headers: { authorization: `Bearer ${key}` }, signal: AbortSignal.timeout(HANDSHAKE_TIMEOUT_MS) });
  } catch (err) {
    throw new TunnelError('unreachable', `Cannot reach ${new URL(server).host} (${err.cause?.code ?? err.message})`);
  }
  const body = await response.json().catch(() => null);
  if (!response.ok || !body) throw rejection(response.status, body);
  return body;
}

function handshake(server, options, key) {
  return new Promise((resolve, reject) => {
    const request = (server.protocol === 'http:' ? http : https).request(server, {
      agent: false,
      headers: {
        connection: 'Upgrade',
        upgrade: PROTOCOL,
        [HEADER]: Buffer.from(JSON.stringify(options)).toString('base64url'),
        ...(key && { authorization: `Bearer ${key}` }),
      },
    });
    const timer = setTimeout(() => request.destroy(new Error('timeout')), HANDSHAKE_TIMEOUT_MS);
    request.on('upgrade', (response, socket, head) => {
      clearTimeout(timer);
      try {
        const info = JSON.parse(Buffer.from(response.headers[HEADER], 'base64url').toString());
        socket.setTimeout(0);
        socket.setNoDelay(true);
        socket.setKeepAlive(true, 30_000);
        if (head.length) socket.unshift(head);
        resolve({ socket, info });
      } catch {
        socket.destroy();
        reject(new TunnelError('unreachable', `${server.host} is not an rproxy tunnel server`));
      }
    });
    request.on('response', async (response) => {
      clearTimeout(timer);
      let text = '';
      try {
        for await (const chunk of response.setEncoding('utf8')) if (text.length < 10_000) text += chunk;
        reject(rejection(response.statusCode, JSON.parse(text)));
      } catch {
        reject(rejection(response.statusCode, null));
      }
    });
    request.on('error', (err) => {
      clearTimeout(timer);
      reject(new TunnelError('unreachable', `Cannot reach ${server.host} (${err.code ?? err.message})`));
    });
    request.end();
  });
}

/** Aradaki Caddy'nin 502'si gibi kod taşımayan yanıtlar geçici sayılır. */
const rejection = (status, body) => new TunnelError(body?.code ?? 'unreachable', body?.error ?? `The server answered HTTP ${status}`);

/** Biçim sunucudaki src/secrets.js ile aynı. */
async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  return `scrypt$${salt.toString('base64url')}$${(await scrypt(password, salt, 32)).toString('base64url')}`;
}
