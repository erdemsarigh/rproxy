import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Cloudflare } from './cloudflare.js';
import { checkWildcard } from './dns-check.js';
import { HealthChecker } from './health.js';
import { networkMatcher, normalizeIp } from './networks.js';
import { HOP_HEADER } from './proxy.js';
import { FailureLimiter, checkAdminPassword, randomToken, verifyPassword } from './secrets.js';
import { isExpired } from './store.js';
import { UserError, formatTarget } from './validate.js';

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
const SESSION_COOKIE = 'rproxy_session';

/** Web panel and API. Runs on a separate port from the public proxy. */
export function createAdmin({ config, store, proxy, certs }) {
  const allowed = networkMatcher(config.admin.allowedNetworks);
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
    const cookie = new RegExp(`(?:^|;\\s*)${SESSION_COOKIE}=([\\w-]+)`).exec(req.headers.cookie ?? '')?.[1];
    if (!cookie || !((sessions.get(cookie) ?? 0) > Date.now())) return null;
    return { session: cookie };
  }

  async function checkPassword(ip, password) {
    if (limiter.blocked(ip)) throw new UserError('Too many failed attempts. Try again in a few minutes.', 429);
    if (!(await verifyPassword(String(password ?? ''), store.state.passwordHash))) {
      limiter.fail(ip);
      throw new UserError('Wrong password.', 403);
    }
    limiter.clear(ip);
  }

  const cookieHeader = (value, maxAge) =>
    `${SESSION_COOKIE}=${value}; Path=/; Max-Age=${maxAge}; HttpOnly; SameSite=Strict`;

  const open = {
    // Caddy's on_demand_tls "ask" request: may it get a certificate for this name?
    'GET /api/tls-check': ({ query }) => {
      if (!proxy.resolveRoute(query.get('domain'))) throw new UserError('No app is published at this name.', 404);
      return { ok: true };
    },
    'POST /api/login': async ({ body, ip, res }) => {
      await checkPassword(ip, body.password);
      if (body.cli) return { token: store.addToken(body.label), domain: config.domain };
      for (const [key, expires] of sessions) if (expires < Date.now()) sessions.delete(key);
      const session = randomToken();
      sessions.set(session, Date.now() + SESSION_TTL_MS);
      res.setHeader('set-cookie', cookieHeader(session, SESSION_TTL_MS / 1000));
      return { ok: true };
    },
  };

  const guarded = {
    'POST /api/logout': ({ who, res }) => {
      if (who.token) store.removeToken(who.token);
      else sessions.delete(who.session);
      res.setHeader('set-cookie', cookieHeader('', 0));
      return { ok: true };
    },
    'POST /api/password': async ({ body, ip, res }) => {
      checkAdminPassword(body.next);
      await checkPassword(ip, body.current);
      await store.setPassword(body.next);
      sessions.clear();
      res.setHeader('set-cookie', cookieHeader('', 0));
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
      if (!config.publicIp) throw new UserError('"publicIp" is not set in config.json.');
      return new Cloudflare(config.cloudflare.apiToken).ensureWildcard(config.domain, config.publicIp, {
        force: body.force === true,
      });
    },
    'POST /api/cert/renew': async () => {
      if (!certs) throw new UserError('Caddy manages the certificates.');
      try {
        await certs.renew();
      } catch (err) {
        throw new UserError(`Could not get a certificate: ${err.message}`, 502);
      }
      return certs.status;
    },
  };

  return async function handleAdmin(req, res) {
    for (const [name, value] of Object.entries(SECURITY_HEADERS)) res.setHeader(name, value);
    try {
      const remote = normalizeIp(req.socket.remoteAddress);
      const proxied = Boolean(req.headers[HOP_HEADER]);
      if (!allowed(remote) || (proxied && !config.admin.allowPublic)) {
        throw new UserError('The admin panel is only available from the local network.', 403);
      }
      const url = new URL(req.url, 'http://admin');
      if (req.method === 'GET' && FILES[url.pathname]) {
        const [file, type] = FILES[url.pathname];
        res.setHeader('content-type', type);
        return res.end(fs.readFileSync(path.join(PUBLIC_DIR, file)));
      }

      const keyed = /^(\/api\/routes)\/([\w-]+)$/.exec(url.pathname);
      const name = `${req.method} ${keyed ? '/api/routes/:key' : url.pathname}`;
      const context = {
        res,
        query: url.searchParams,
        key: keyed?.[2],
        ip: proxied ? String(req.headers['x-real-ip']) : remote,
        who: credential(req),
      };
      if (!Object.hasOwn(open, name) && !context.who) throw new UserError('Login required.', 401);
      const handler = Object.hasOwn(open, name) ? open[name] : Object.hasOwn(guarded, name) && guarded[name];
      if (!handler) throw new UserError('Not found.', 404);
      if (req.method !== 'GET') context.body = await readJson(req);
      const result = await handler(context);
      sendJson(res, res.statusCode, result);
    } catch (err) {
      if (!(err instanceof UserError)) console.error('[admin]', err);
      sendJson(res, err instanceof UserError ? err.status : 500, {
        error: err instanceof UserError ? err.message : 'Unexpected server error.',
      });
    }
  };
}

function sendJson(res, status, value) {
  res.statusCode = status;
  res.setHeader('content-type', 'application/json; charset=utf-8');
  res.end(JSON.stringify(value));
}

/** Requiring a JSON content type also stops other sites from sending requests with a form. */
async function readJson(req) {
  if (!/^application\/json\b/i.test(req.headers['content-type'] ?? '')) {
    throw new UserError('The request body must be application/json.', 415);
  }
  let text = '';
  for await (const chunk of req.setEncoding('utf8')) {
    text += chunk;
    if (text.length > 64 * 1024) throw new UserError('The request is too large.', 413);
  }
  try {
    const value = JSON.parse(text || '{}');
    if (value && typeof value === 'object' && !Array.isArray(value)) return value;
  } catch {
    // the error below covers both cases
  }
  throw new UserError('The request body is not a valid JSON object.');
}
