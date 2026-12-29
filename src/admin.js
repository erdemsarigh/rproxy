import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Cloudflare } from './cloudflare.js';
import { checkWildcard } from './dns-check.js';
import { HealthChecker } from './health.js';
import { networkMatcher, normalizeIp, resolveClient } from './networks.js';
import { HOP_HEADER } from './proxy.js';
import { FailureLimiter, checkAdminPassword, randomToken, verifyPassword } from './secrets.js';
import { isExpired } from './store.js';
import { UserError, formatTarget } from './validate.js';
import { isPaid } from './members.js';

const PUBLIC_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'public');
const FILES = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/app.js': ['app.js', 'text/javascript; charset=utf-8'],
  '/style.css': ['style.css', 'text/css; charset=utf-8'],
  '/icon.svg': ['icon.svg', 'image/svg+xml'],
};
const SECURITY_HEADERS = {
  'content-security-policy': "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'cache-control': 'no-store',
};
const SESSION_TTL_MS = 7 * 24 * 3600_000;
// HTTPS'te "__Host-" öneki kullanılır: aynı alan altındaki bir kullanıcı yayını (*.rproxy.app) bu çerezi bırakamaz veya ezemez.
const sessionCookie = (req) => (isHttps(req) ? '__Host-rproxy_session' : 'rproxy_session');
/** Öndeki Caddy veya RProxy arayüzü HTTPS ile mi sunuyor? */
const isHttps = (req) => req.headers['x-forwarded-proto'] === 'https';

/** Yönetim arayüzü ve API. İnternete açık proxy'den ayrı bir portta çalışır. */
export function createAdmin({ config, store, proxy, certs, members, tunnels }) {
  const allowed = networkMatcher(config.admin.allowedNetworks);
  const isTrusted = networkMatcher(config.proxy.trustedProxies);
  const limiter = new FailureLimiter();
  const health = new HealthChecker();
  const sessions = new Map();

  const describe = (route) => {
    const { auth, ...rest } = route;
    return {
      ...rest,
      auth: auth && { username: auth.username },
      target: formatTarget(route),
      url: `https://${route.subdomain}.${config.domain}`,
      expired: isExpired(route),
      requests: proxy.stats.get(route.id)?.requests ?? 0,
      lastAt: proxy.stats.get(route.id)?.lastAt ?? null,
      openConnections: proxy.openCount(route.id),
    };
  };

  function credential(req) {
    const bearer = /^Bearer (.+)$/.exec(req.headers.authorization ?? '')?.[1];
    if (bearer) return store.hasToken(bearer) ? { token: bearer } : null;
    const cookie = new RegExp(`(?:^|;\\s*)${sessionCookie(req)}=([\\w-]+)`).exec(req.headers.cookie ?? '')?.[1];
    if (!cookie || !((sessions.get(cookie) ?? 0) > Date.now())) return null;
    return { session: cookie };
  }

  async function checkPassword(ip, password) {
    if (limiter.blocked(ip)) throw new UserError('Çok fazla hatalı deneme. Birkaç dakika sonra tekrar deneyin.', 429);
    // Eşzamanlı denemeler sınırı aşamasın diye deneme baştan hatalı sayılır, doğruysa silinir.
    limiter.fail(ip);
    if (!(await verifyPassword(String(password ?? ''), store.state.passwordHash))) throw new UserError('Parola hatalı.', 403);
    limiter.clear(ip);
  }

  const cookieHeader = (req, value, maxAge) =>
    `${sessionCookie(req)}=${value}; Path=/; Max-Age=${maxAge};${isHttps(req) ? ' Secure;' : ''} HttpOnly; SameSite=Strict`;

  const describeMember = (member) => {
    const { keyHash, ...rest } = member;
    return { ...rest, active: isPaid(member), names: members.namesOf(member) };
  };
  const describeTunnel = ({ route, ip, memberId, named, openedAt }) => ({
    subdomain: route.subdomain,
    url: `https://${route.subdomain}.${config.domain}`,
    port: route.port,
    auth: route.auth && { username: route.auth.username },
    member: members.byId(memberId)?.email ?? null,
    named,
    usage: route.meter.describe(),
    ip,
    openedAt,
    requests: proxy.stats.get(route.id)?.requests ?? 0,
    openConnections: proxy.openCount(route.id),
  });

  const open = {
    // Caddy'nin "get_certificate http" isteği. Özel anahtar içerdiği için yalnızca aynı makineye açık.
    'GET /api/caddy-cert': ({ remote, proxied, res }) => {
      if (proxied || !isLoopback(remote)) throw new UserError('Yalnızca aynı makineden okunabilir.', 403);
      if (!certs?.current) {
        res.statusCode = 204;
        return null;
      }
      res.setHeader('content-type', 'application/x-pem-file');
      return `${certs.current.cert.trim()}\n${certs.current.key.trim()}\n`;
    },
    // Caddy'nin on_demand_tls "ask" sorusu: bu isim için sertifika alınabilir mi?
    'GET /api/tls-check': ({ query }) => {
      if (!tunnels?.isEndpoint(query.get('domain')) && !proxy.resolveRoute(query.get('domain'))) throw new UserError('Bu alan adında yayın yok.', 404);
      return { ok: true };
    },
    'POST /api/login': async ({ body, ip, res }) => {
      await checkPassword(ip, body.password);
      if (body.cli) return { token: store.addToken(body.label), domain: config.domain };
      for (const [key, expires] of sessions) if (expires < Date.now()) sessions.delete(key);
      const session = randomToken();
      sessions.set(session, Date.now() + SESSION_TTL_MS);
      res.setHeader('set-cookie', cookieHeader(res.req, session, SESSION_TTL_MS / 1000));
      return { ok: true };
    },
  };

  const guarded = {
    'POST /api/logout': ({ who, res }) => {
      if (who.token) store.removeToken(who.token);
      else sessions.delete(who.session);
      res.setHeader('set-cookie', cookieHeader(res.req, '', 0));
      return { ok: true };
    },
    'POST /api/password': async ({ body, ip, res }) => {
      checkAdminPassword(body.next);
      await checkPassword(ip, body.current);
      await store.setPassword(body.next);
      sessions.clear();
      res.setHeader('set-cookie', cookieHeader(res.req, '', 0));
      return { ok: true };
    },
    'GET /api/status': () => ({
      domain: config.domain,
      mode: config.mode,
      publicIp: config.publicIp,
      canSyncDns: Boolean(config.cloudflare.apiToken && config.publicIp),
      certificate: certs?.status ?? null,
    }),
    'GET /api/routes': () => store.routes.map(describe),
    'POST /api/routes': async ({ body, res }) => {
      const route = await store.addRoute(body);
      res.statusCode = 201;
      return describe(route);
    },
    'PATCH /api/routes/:key': async ({ key, body }) => describe(await store.updateRoute(key, body)),
    'DELETE /api/routes/:key': ({ key }) => {
      const route = store.removeRoute(key);
      proxy.stats.delete(route.id);
      return describe(route);
    },
    'GET /api/health': async ({ query }) => {
      const only = query.get('route');
      const routes = only ? [store.find(only)] : store.routes;
      return Object.fromEntries(await Promise.all(routes.map(async (r) => [r.id, await health.check(r)])));
    },
    'GET /api/logs': ({ query }) => {
      const only = query.get('route');
      return proxy.log.filter((entry) => !only || entry.subdomain === only).toReversed().slice(0, 200);
    },
    'GET /api/dns': () => checkWildcard(config.domain, config.publicIp),
    'POST /api/dns/sync': ({ body }) => {
      if (!config.publicIp) throw new UserError('config.json içinde "publicIp" tanımlı değil.');
      return new Cloudflare(config.cloudflare.apiToken).ensureWildcard(config.domain, config.publicIp, {
        force: body.force === true,
      });
    },
    'POST /api/cert/renew': async () => {
      if (!certs) throw new UserError('Sertifikaları Caddy yönetiyor.');
      try {
        await certs.renew();
      } catch (err) {
        throw new UserError(`Sertifika alınamadı: ${err.message}`, 502);
      }
      return certs.status;
    },
  };

  if (tunnels) {
    Object.assign(guarded, {
      'GET /api/members': () => members.list.map(describeMember),
      'POST /api/members': ({ body, res }) => {
        const { member, key } = members.add(body);
        res.statusCode = 201;
        return { ...describeMember(member), key };
      },
      'PATCH /api/members/:key': ({ key: id, body }) => {
        const { member, key } = members.update(id, body);
        tunnels.recheck();
        return { ...describeMember(member), key };
      },
      'DELETE /api/members/:key': ({ key }) => {
        const member = members.remove(key);
        tunnels.recheck();
        return { email: member.email };
      },
      'DELETE /api/names/:key': ({ key }) => {
        members.releaseName(key);
        return { ok: true };
      },
      'GET /api/tunnels': () => [...tunnels.active.values()].map(describeTunnel),
      'DELETE /api/tunnels/:key': ({ key, body }) => {
        const tunnel = tunnels.active.get(key);
        if (!tunnel) throw new UserError(`Açık tünel yok: ${key}`, 404);
        const summary = describeTunnel(tunnel);
        if (body.block === true) {
          members.block(tunnel.ip);
          // Aynı adresten açılmış diğer tüneller de kapanır.
          for (const [name, other] of [...tunnels.active]) if (other.ip === tunnel.ip) tunnels.end(name, 'blocked');
        } else {
          tunnels.end(key);
        }
        return summary;
      },
      'GET /api/blocked': () => members.state.blockedIps,
      'DELETE /api/blocked/:key': ({ key }) => {
        members.unblock(key);
        return { ok: true };
      },
    });
  }

  return async function handleAdmin(req, res) {
    for (const [name, value] of Object.entries(SECURITY_HEADERS)) res.setHeader(name, value);
    try {
      const remote = normalizeIp(req.socket.remoteAddress);
      const proxied = Boolean(req.headers[HOP_HEADER]);
      if (!allowed(remote) || (proxied && !config.admin.allowPublic)) {
        throw new UserError('Yönetim arayüzü yalnızca yerel ağdan kullanılabilir.', 403);
      }
      // Arayüz Caddy'den yayınlanıyorsa (app.<alan>) bağlantı aynı makineden gelir, ziyaretçi bu başlıktadır.
      const forwarded = req.headers['x-forwarded-for'];
      const url = new URL(req.url, 'http://admin');
      if (req.method === 'GET' && FILES[url.pathname]) {
        const [file, type] = FILES[url.pathname];
        res.setHeader('content-type', type);
        return res.end(fs.readFileSync(path.join(PUBLIC_DIR, file)));
      }

      const keyed = /^\/api\/(routes|members|names|tunnels|blocked)\/([^/]+)$/.exec(url.pathname);
      const name = `${req.method} ${keyed ? `/api/${keyed[1]}/:key` : url.pathname}`;
      const context = {
        res,
        query: url.searchParams,
        key: keyed && decodeKey(keyed[2]),
        remote,
        proxied: proxied || forwarded !== undefined,
        ip: proxied ? String(req.headers['x-real-ip']) : resolveClient(remote, forwarded, isTrusted).ip,
        who: credential(req),
      };
      if (!Object.hasOwn(open, name) && !context.who) throw new UserError('Giriş gerekli.', 401);
      const handler = Object.hasOwn(open, name) ? open[name] : Object.hasOwn(guarded, name) && guarded[name];
      if (!handler) throw new UserError('Bulunamadı.', 404);
      if (req.method !== 'GET') context.body = await readJson(req);
      const result = await handler(context);
      if (typeof result === 'string' || result === null) return res.end(result ?? undefined);
      sendJson(res, res.statusCode, result);
    } catch (err) {
      if (!(err instanceof UserError)) console.error('[admin]', err);
      sendJson(res, err instanceof UserError ? err.status : 500, {
        error: err instanceof UserError ? err.message : 'Beklenmeyen sunucu hatası.',
      });
    }
  };
}

const isLoopback = networkMatcher(['loopback']);

function decodeKey(text) {
  try {
    return decodeURIComponent(text);
  } catch {
    throw new UserError('Geçersiz adres.');
  }
}

function sendJson(res, status, value) {
  res.statusCode = status;
  res.setHeader('content-type', 'application/json; charset=utf-8');
  res.end(JSON.stringify(value));
}

/** JSON içerik türü şartı, başka bir sitenin formla istek göndermesini de engeller. */
async function readJson(req) {
  if (!/^application\/json\b/i.test(req.headers['content-type'] ?? '')) {
    throw new UserError('İstek gövdesi application/json olmalı.', 415);
  }
  let text = '';
  for await (const chunk of req.setEncoding('utf8')) {
    text += chunk;
    if (text.length > 64 * 1024) throw new UserError('İstek çok büyük.', 413);
  }
  try {
    const value = JSON.parse(text || '{}');
    if (value && typeof value === 'object' && !Array.isArray(value)) return value;
  } catch {
    // aşağıdaki hata her iki durumu da anlatıyor
  }
  throw new UserError('İstek gövdesi geçerli bir JSON nesnesi değil.');
}
