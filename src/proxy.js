import crypto from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { networkMatcher, resolveClient } from './networks.js';
import { VISIT_COOKIE, errorPage, warningPage } from './pages.js';
import { FailureLimiter, safeEqual, verifyPassword } from './secrets.js';
import { isActive } from './store.js';
import { formatHostPort, formatTarget } from './validate.js';

/** Her iletilen isteğe eklenir: döngüyü yakalar ve yönetim API'sinin internete sızmasını önler. */
export const HOP_HEADER = 'x-rproxy-hop';

const CONNECT_TIMEOUT_MS = 5_000;
/** Uyarı sayfasını atlamak isteyen istemciler herhangi bir değerle gönderir. */
const SKIP_WARNING_HEADER = 'rproxy-skip-browser-warning';
const AUTH_COOKIE = '__Host-rproxy';
const AUTH_COOKIE_TTL_S = 7 * 24 * 3600;
const LOG_SIZE = 500;

const HOP_BY_HOP = new Set([
  'connection', 'keep-alive', 'proxy-connection', 'proxy-authenticate', 'proxy-authorization',
  'te', 'trailer', 'transfer-encoding', 'upgrade', 'http2-settings', 'expect',
]);
const REPLACED = new Set(['host', 'forwarded', 'x-forwarded-for', 'x-forwarded-proto', 'x-forwarded-host', 'x-real-ip']);
const RETRYABLE = new Set(['GET', 'HEAD', 'OPTIONS']);

export class Proxy {
  constructor({ config, store, tunnels = null }) {
    this.domain = config.domain;
    this.store = store;
    this.tunnels = tunnels;
    if (tunnels) {
      tunnels.onClose = (route) => {
        this.closeRoute(route.id);
        this.stats.delete(route.id);
      };
    }
    this.isTrusted = networkMatcher(config.proxy.trustedProxies);
    this.limiter = new FailureLimiter();
    this.verified = new Map();
    this.log = [];
    this.stats = new Map();
    /** routeId -> açık bağlantıları kapatan fonksiyonlar */
    this.open = new Map();

    const agentOptions = { keepAlive: true, keepAliveMsecs: 15_000, maxFreeSockets: 32 };
    this.agents = {
      http: new http.Agent(agentOptions),
      https: new https.Agent(agentOptions),
      insecure: new https.Agent({ ...agentOptions, rejectUnauthorized: false }),
    };

    store.on('route-changed', (route) => this.closeRoute(route.id));
    this.expiryTimer = setInterval(() => {
      for (const route of store.routes) if (!isActive(route)) this.closeRoute(route.id);
    }, 5_000).unref();
  }

  /** Yayın kapatılınca WebSocket ve uzun süren yanıtlar da kesilir. */
  closeRoute(id) {
    for (const close of [...(this.open.get(id) ?? [])]) close();
  }

  close() {
    clearInterval(this.expiryTimer);
    for (const id of [...this.open.keys()]) this.closeRoute(id);
    for (const agent of Object.values(this.agents)) agent.destroy();
  }

  #track(id, close) {
    if (!this.open.has(id)) this.open.set(id, new Set());
    const set = this.open.get(id);
    set.add(close);
    return () => {
      set.delete(close);
      if (!set.size && this.open.get(id) === set) this.open.delete(id);
    };
  }

  openCount(id) {
    return this.open.get(id)?.size ?? 0;
  }

  resolveRoute(authority) {
    const hostname = String(authority ?? '').toLowerCase().replace(/:\d+$/, '').replace(/\.$/, '');
    const suffix = `.${this.domain}`;
    return hostname.endsWith(suffix) ? this.#active(hostname.slice(0, -suffix.length)) : null;
  }

  #active(subdomain) {
    return this.store.active(subdomain) ?? this.tunnels?.route(subdomain) ?? null;
  }

  /** İletmeden önceki ortak kontroller. Reddedilen istek için { deny } döner. */
  async #admit(req) {
    const authority = req.headers[':authority'] ?? req.headers.host;
    const client = resolveClient(req.socket.remoteAddress, req.headers['x-forwarded-for'], this.isTrusted);
    const context = { authority, client, startedAt: Date.now(), method: req.method, path: req.url.split('?')[0] };

    if (req.headers[HOP_HEADER]) {
      return { ...context, deny: [508, 'Yönlendirme döngüsü', 'Bu yayının hedefi yine RProxy adresini gösteriyor.'] };
    }
    const route = this.resolveRoute(authority);
    if (!route) return { ...context, deny: [404, 'Bu adreste yayın yok', 'Adresi kontrol edin veya yayını açan kişiye sorun.'] };

    // Parola sorulmadan önce gösterilir; ziyaretçi parolasını nereye yazdığını bilsin.
    if (route.meter?.free && needsWarning(req)) {
      const page = warningPage(`${route.subdomain}.${this.domain}`, /^\s*tr/i.test(req.headers['accept-language'] ?? '') ? 'tr' : 'en');
      return { ...context, route, deny: [200], denyPage: page };
    }

    const auth = await this.#authorize(route, req, client.ip);
    // Parola doğrulanırken yayın kapatılmış olabilir.
    if (this.#active(route.subdomain) !== route) {
      return { ...context, deny: [404, 'Bu adreste yayın yok', 'Yayın az önce değişti veya kapatıldı.'] };
    }
    if (!auth.deny && route.meter && !this.tunnels.takeRequest(route)) {
      return { ...context, route, deny: [403, 'Aylık sınır doldu', 'Bu yayının aylık kullanım hakkı bitti.'] };
    }
    return { ...context, route, ...auth };
  }

  async #authorize(route, req, ip) {
    if (!route.auth) return {};
    const cookie = readCookie(req.headers.cookie, AUTH_COOKIE);
    const header = req.headers.authorization;
    if (cookie && this.#validCookie(route, cookie)) {
      // Tarayıcı aynı parolayı her istekte yollar; uygulamaya sızdırma. Uygulamanın kendi başlığına dokunma.
      return { dropAuthorization: /^basic /i.test(header ?? '') && this.verified.has(this.#credentialKey(route, header)) };
    }
    if (this.limiter.blocked(ip)) {
      return { deny: [429, 'Çok fazla hatalı deneme', 'Birkaç dakika sonra tekrar deneyin.'] };
    }
    const match = /^basic\s+([a-z0-9+/=]+)$/i.exec(header ?? '');
    if (match) {
      const [, username, password] = /^([^:]*):(.*)$/s.exec(Buffer.from(match[1], 'base64').toString()) ?? [];
      const key = this.#credentialKey(route, header);
      const valid = this.verified.has(key)
        || (username !== undefined && safeEqual(username, route.auth.username)
          && (await verifyPassword(password, route.auth.passwordHash)));
      if (valid) {
        if (this.verified.size > 1_000) this.verified.clear();
        this.verified.set(key, true);
        this.limiter.clear(ip);
        return { dropAuthorization: true, setCookie: this.#issueCookie(route) };
      }
      this.limiter.fail(ip);
    }
    return {
      deny: [401, 'Parola gerekli', 'Bu yayın parola ile korunuyor.'],
      denyHeaders: { 'www-authenticate': 'Basic realm="RProxy", charset="UTF-8"' },
    };
  }

  #hmac(text) {
    return crypto.createHmac('sha256', this.store.state.cookieSecret).update(text).digest('base64url');
  }

  // Parola özeti imzaya dahil olduğu için parola değişince eski çerezler geçersiz olur.
  #signature(route, expires) {
    return this.#hmac(`${route.id}|${route.auth.username}|${route.auth.passwordHash}|${expires}`);
  }

  #credentialKey(route, header) {
    return this.#hmac(`${route.id}|${route.auth.username}|${route.auth.passwordHash}|${header}`);
  }

  #issueCookie(route) {
    const expires = Math.floor(Date.now() / 1000) + AUTH_COOKIE_TTL_S;
    return `${AUTH_COOKIE}=${expires}.${this.#signature(route, expires)}; Path=/; Max-Age=${AUTH_COOKIE_TTL_S}; Secure; HttpOnly; SameSite=Lax`;
  }

  #validCookie(route, value) {
    const [expires, signature] = value.split('.');
    return Number(expires) > Date.now() / 1000 && safeEqual(signature ?? '', this.#signature(route, Number(expires)));
  }

  #record(context, status) {
    const { route, client, method, path, startedAt } = context;
    this.log.push({
      time: new Date(startedAt).toISOString(),
      subdomain: route?.subdomain ?? null,
      host: String(context.authority ?? '').slice(0, 200),
      method,
      path: path.slice(0, 300),
      status,
      ms: Date.now() - startedAt,
      ip: client.ip,
    });
    if (this.log.length > LOG_SIZE) this.log.splice(0, this.log.length - LOG_SIZE);
    if (route) {
      const stats = this.stats.get(route.id) ?? { requests: 0, lastAt: null };
      stats.requests++;
      stats.lastAt = new Date(startedAt).toISOString();
      this.stats.set(route.id, stats);
    }
  }

  #upstreamOptions(req, context) {
    const { route, authority, client } = context;
    const target = formatHostPort(route.host, route.port);
    const named = new Set(String(req.headers.connection ?? '').toLowerCase().split(',').map((s) => s.trim()));
    const headers = {};
    for (const [name, value] of Object.entries(req.headers)) {
      if (name.startsWith(':') || HOP_BY_HOP.has(name) || REPLACED.has(name) || named.has(name)) continue;
      headers[name] = value;
    }
    if (context.dropAuthorization) delete headers.authorization;
    if (headers.cookie) {
      headers.cookie = withoutCookie(withoutCookie(headers.cookie, AUTH_COOKIE), VISIT_COOKIE);
      if (!headers.cookie) delete headers.cookie;
    }
    headers.host = route.hostHeader === 'target' ? target : authority;
    if (route.hostHeader === 'target' && headers.origin === `https://${authority}`) {
      headers.origin = formatTarget(route);
    }
    headers['x-forwarded-for'] = client.chain.join(', ');
    headers['x-forwarded-host'] = authority;
    headers['x-forwarded-proto'] = 'https';
    headers['x-real-ip'] = client.ip;
    headers[HOP_HEADER] = '1';

    const secure = route.protocol === 'https';
    return {
      protocol: `${route.protocol}:`,
      host: route.host,
      port: route.port,
      method: req.method,
      path: req.url,
      headers,
      agent: route.agent ? route.agent : secure ? (route.insecureTls ? this.agents.insecure : this.agents.https) : this.agents.http,
      ...(secure && { rejectUnauthorized: !route.insecureTls, servername: net.isIP(route.host) ? '' : route.host }),
    };
  }

  handleRequest = async (req, res) => {
    if (this.tunnels?.isEndpoint(req.headers[':authority'] ?? req.headers.host)) return this.tunnels.handleRequest(req, res);
    const context = await this.#admit(req);
    if (res.destroyed || res.stream?.destroyed) return;
    if (context.deny) {
      const [status, title, detail] = context.deny;
      this.#record(context, status);
      this.#sendPage(req, res, status, context.denyPage ?? errorPage(status, title, detail), context.denyHeaders);
      return;
    }
    this.#forward(req, res, context);
  };

  #sendPage(req, res, status, body, headers = {}) {
    res.writeHead(status, {
      ...headers,
      'content-type': 'text/html; charset=utf-8',
      'content-length': Buffer.byteLength(body),
      'cache-control': 'no-store',
      // Okunmamış gövdeyle açık kalan HTTP/1.1 bağlantısını yeniden kullanma.
      ...(req.httpVersionMajor === 1 && !req.complete && { connection: 'close' }),
    });
    res.end(req.method === 'HEAD' ? undefined : body);
  }

  #forward(req, res, context) {
    const { route } = context;
    const http2 = req.httpVersionMajor === 2;
    const options = this.#upstreamOptions(req, context);
    const hasBody = http2 ? !req.stream.endAfterHeaders : 'content-length' in req.headers || 'transfer-encoding' in req.headers;
    // Uzunluğu bilinmeyen gövde her yöntemde açıkça chunked gitmeli; yoksa hedef onu ikinci bir istek sanabilir.
    if (hasBody && (!('content-length' in req.headers) || 'transfer-encoding' in req.headers)) {
      delete options.headers['content-length'];
      options.headers['transfer-encoding'] = 'chunked';
    }

    let upstream;
    let finished = false;
    let responded = false;
    const abort = () => {
      upstream?.destroy();
      if (http2) res.stream.close(2 /* INTERNAL_ERROR */);
      else res.destroy();
    };
    const untrack = this.#track(route.id, abort);
    res.on('close', () => {
      finished = true;
      untrack();
      upstream?.destroy();
    });

    const send = (retried) => {
      upstream = this.#request(options);
      upstream.on('response', (response) => {
        responded = true;
        this.#record(context, response.statusCode);
        response.on('error', abort);
        response.on('aborted', abort);
        res.writeHead(response.statusCode, this.#responseHeaders(response, context));
        res.flushHeaders();
        response.pipe(res);
      });
      upstream.on('error', (err) => {
        // Yanıt geldikten sonraki kopmaları yanıtın kendi olayları ele alır; hedef gövdeyi okumadan 413 dönebilir.
        if (finished || responded) return;
        // Hedef, boştaki keep-alive bağlantısını tam o anda kapattıysa bir kez yenile.
        if (!retried && !hasBody && upstream.reusedSocket && err.code === 'ECONNRESET' && RETRYABLE.has(req.method)) {
          return send(true);
        }
        const status = err.code === 'RPROXY_TIMEOUT' ? 504 : 502;
        this.#record(context, status);
        console.warn(`[proxy] ${route.subdomain} -> ${formatTarget(route)}: ${err.code ?? ''} ${err.message}`);
        this.#sendPage(req, res, status, errorPage(status, 'Uygulamaya ulaşılamıyor', 'Yayın açık ancak arkasındaki uygulama yanıt vermiyor.'));
      });
      if (hasBody) {
        req.pipe(upstream);
      } else {
        upstream.end();
      }
    };
    send(false);
  }

  #request(options) {
    const request = (options.protocol === 'https:' ? https : http).request(options);
    request.on('socket', (socket) => {
      if (!socket.connecting) return;
      const timer = setTimeout(() => {
        request.destroy(Object.assign(new Error('bağlantı zaman aşımı'), { code: 'RPROXY_TIMEOUT' }));
      }, CONNECT_TIMEOUT_MS);
      const clear = () => clearTimeout(timer);
      socket.once(options.protocol === 'https:' ? 'secureConnect' : 'connect', clear);
      socket.once('close', clear);
    });
    return request;
  }

  #responseHeaders(response, { route, authority, setCookie }) {
    const named = new Set(String(response.headers.connection ?? '').toLowerCase().split(',').map((s) => s.trim()));
    const headers = {};
    for (const [name, values] of Object.entries(response.headersDistinct)) {
      if (named.has(name)) continue;
      // HTTP/1.1 istemciye chunked çerçevelemeyi Node kendisi ekler.
      if (HOP_BY_HOP.has(name)) continue;
      headers[name] = values.length === 1 ? values[0] : values;
    }
    if (typeof headers.location === 'string') headers.location = publicLocation(headers.location, route, authority);
    if (setCookie) headers['set-cookie'] = [headers['set-cookie'] ?? [], setCookie].flat();
    return headers;
  }

  handleUpgrade = async (req, socket, head) => {
    socket.on('error', () => socket.destroy());
    if (this.tunnels?.isEndpoint(req.headers.host)) {
      const client = resolveClient(req.socket.remoteAddress, req.headers['x-forwarded-for'], this.isTrusted);
      return this.tunnels.handleUpgrade(req, socket, head, client);
    }
    const context = await this.#admit(req);
    if (socket.destroyed) return;
    if (context.deny) {
      this.#record(context, context.deny[0]);
      return rejectSocket(socket, context.deny[0], context.denyHeaders);
    }

    const { route } = context;
    const options = this.#upstreamOptions(req, context);
    options.headers.connection = 'Upgrade';
    options.headers.upgrade = req.headers.upgrade;
    options.agent = route.agent ?? false;

    const upstream = this.#request(options);
    let upstreamSocket;
    const close = () => {
      upstream.destroy();
      upstreamSocket?.destroy();
      socket.destroy();
    };
    const untrack = this.#track(route.id, close);
    socket.on('close', () => {
      untrack();
      close();
    });

    upstream.on('upgrade', (response, connection, upstreamHead) => {
      upstreamSocket = connection;
      this.#record(context, 101);
      connection.on('error', close);
      connection.on('close', close);
      for (const s of [socket, connection]) {
        s.setTimeout(0);
        s.setNoDelay(true);
        s.setKeepAlive(true, 30_000);
      }
      socket.write(rawHead(response, context.setCookie));
      if (upstreamHead.length) socket.write(upstreamHead);
      if (head.length) connection.write(head);
      connection.pipe(socket).pipe(connection);
    });
    // Hedef yükseltmeyi kabul etmediyse yanıtını aktar ve bağlantıyı kapat.
    upstream.on('response', (response) => {
      this.#record(context, response.statusCode);
      response.on('error', close);
      socket.write(rawHead(response, null, true));
      response.pipe(socket);
    });
    upstream.on('error', (err) => {
      if (upstreamSocket || socket.destroyed) return;
      console.warn(`[proxy] ${route.subdomain} -> ${formatTarget(route)} (upgrade): ${err.code ?? ''} ${err.message}`);
      this.#record(context, 502);
      rejectSocket(socket, 502);
    });
    upstream.end();
  };
}

function rejectSocket(socket, status, headers = {}) {
  const lines = Object.entries({ ...headers, connection: 'close', 'content-length': 0 }).map(([k, v]) => `${k}: ${v}\r\n`);
  finishSocket(socket, `HTTP/1.1 ${status} ${http.STATUS_CODES[status]}\r\n${lines.join('')}\r\n`);
}

/** Yanıtı yazıp soketi kapatır. Karşı taraf veri göndermeyi sürdürürse soket açık kalmasın. */
export function finishSocket(socket, text) {
  socket.end(text);
  socket.resume();
  const timer = setTimeout(() => socket.destroy(), 5_000).unref();
  socket.on('close', () => clearTimeout(timer));
}

function rawHead(response, setCookie, closing = false) {
  let head = `HTTP/1.1 ${response.statusCode} ${response.statusMessage}\r\n`;
  for (let i = 0; i < response.rawHeaders.length; i += 2) {
    // Node gövdeyi çözdüğü için, bağlantı kapanışıyla biten yanıtta çerçeveleme başlığı gönderilmez.
    if (closing && HOP_BY_HOP.has(response.rawHeaders[i].toLowerCase())) continue;
    head += `${response.rawHeaders[i]}: ${response.rawHeaders[i + 1]}\r\n`;
  }
  if (closing) head += 'connection: close\r\n';
  if (setCookie) head += `set-cookie: ${setCookie}\r\n`;
  return `${head}\r\n`;
}

/** Hedefin kendi iç adresine verdiği yönlendirmeyi genel adrese çevirir. */
function publicLocation(location, route, authority) {
  if (!/^https?:\/\//i.test(location) || !URL.canParse(location)) return location;
  const url = new URL(location);
  const port = Number(url.port) || (url.protocol === 'https:' ? 443 : 80);
  const internal = url.hostname.replace(/^\[|\]$/g, '') === route.host && port === route.port;
  // Host başlığını koruyan uygulama, TLS'i görmediği için http:// üretebilir.
  const downgraded = url.protocol === 'http:' && url.host === authority;
  return internal || downgraded ? `https://${authority}${url.pathname}${url.search}${url.hash}` : location;
}

/** Tarayıcıda açılan sayfa mı? API istemcileri, webhook'lar ve sayfanın kendi istekleri uyarı görmez. */
function needsWarning({ method, headers }) {
  const mode = headers['sec-fetch-mode'];
  return method === 'GET' && !headers.upgrade && !(SKIP_WARNING_HEADER in headers) && /^Mozilla\//.test(headers['user-agent'] ?? '')
    && (mode ? mode === 'navigate' : /text\/html/.test(headers.accept ?? '')) && readCookie(headers.cookie, VISIT_COOKIE) !== '1';
}

function readCookie(header, name) {
  for (const part of String(header ?? '').split(';')) {
    const text = part.trim();
    if (text.startsWith(`${name}=`)) return text.slice(name.length + 1);
  }
  return null;
}

const withoutCookie = (header, name) =>
  header.split(';').map((part) => part.trim()).filter((part) => part && !part.startsWith(`${name}=`)).join('; ');
