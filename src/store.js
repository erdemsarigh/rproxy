import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import path from 'node:path';
import { writeJson } from './config.js';
import { hashPassword, randomToken, sha256 } from './secrets.js';
import { UserError, formatTarget, parseDuration, parseSubdomain, parseTarget } from './validate.js';

/**
 * Yayınlar, yönetim parolası ve CLI anahtarları. Tek JSON dosyasında tutulur.
 * Bir yayın değiştiğinde "route-changed" olayı yayınlanır.
 */
export class Store extends EventEmitter {
  constructor(dataDir) {
    super();
    this.file = path.join(dataDir, 'state.json');
    this.state = { passwordHash: null, cookieSecret: randomToken(), tokens: [], routes: [] };
    try {
      Object.assign(this.state, JSON.parse(fs.readFileSync(this.file, 'utf8')));
    } catch (err) {
      if (err.code !== 'ENOENT') throw new UserError(`${this.file} okunamadı: ${err.message}`);
    }
    this.#index();
  }

  #index() {
    this.bySubdomain = new Map(this.state.routes.map((route) => [route.subdomain, route]));
  }

  /** Önce diske yazar; yazma başarısızsa bellekteki durum değişmez. */
  #commit(changes) {
    const next = { ...this.state, ...changes };
    writeJson(this.file, next);
    this.state = next;
    this.#index();
  }

  get routes() {
    return this.state.routes;
  }

  /** Şu anda internete açık olan yayını döndürür. */
  active(subdomain) {
    const route = this.bySubdomain.get(subdomain);
    return route && isActive(route) ? route : null;
  }

  find(idOrSubdomain) {
    const key = String(idOrSubdomain).toLowerCase();
    const route = this.state.routes.find((r) => r.id === key) ?? this.bySubdomain.get(key);
    if (!route) throw new UserError(`Yayın bulunamadı: ${idOrSubdomain}`, 404);
    return route;
  }

  async addRoute(input) {
    const route = {
      id: crypto.randomUUID(),
      subdomain: '',
      protocol: 'http',
      host: '',
      port: 0,
      description: '',
      enabled: true,
      hostHeader: 'preserve',
      insecureTls: false,
      auth: null,
      expiresAt: null,
      createdAt: new Date().toISOString(),
    };
    if (!input.target) throw new UserError('Hedef gerekli. Örnek: 192.168.1.20:3000');
    const changes = await routeChanges({ ...input, subdomain: input.subdomain || randomSubdomain(input.target) }, route);
    Object.assign(route, changes);
    this.#assertFree(route);
    this.#commit({ routes: [...this.state.routes, route] });
    return route;
  }

  async updateRoute(idOrSubdomain, input) {
    const { id } = this.find(idOrSubdomain);
    const changes = await routeChanges(input, this.find(id));
    // Parola özetlenirken yayın silinmiş veya değişmiş olabilir; güncel hali al.
    const route = { ...this.find(id), ...changes };
    this.#assertFree(route);
    this.#commit({ routes: this.state.routes.map((r) => (r.id === id ? route : r)) });
    this.emit('route-changed', route);
    return route;
  }

  removeRoute(idOrSubdomain) {
    const route = this.find(idOrSubdomain);
    this.#commit({ routes: this.state.routes.filter((r) => r !== route) });
    this.emit('route-changed', { ...route, enabled: false });
    return route;
  }

  #assertFree(route) {
    const existing = this.bySubdomain.get(route.subdomain);
    if (existing && existing.id !== route.id) {
      throw new UserError(`"${route.subdomain}" zaten kullanılıyor (${formatTarget(existing)}).`, 409);
    }
  }

  /** Parola değişince önceki CLI anahtarları da geçersiz olur. */
  async setPassword(password) {
    const passwordHash = await hashPassword(password);
    this.#commit({ passwordHash, tokens: [] });
  }

  addToken(label) {
    const token = randomToken();
    const entry = { hash: sha256(token), label: String(label ?? '').slice(0, 80), createdAt: new Date().toISOString() };
    this.#commit({ tokens: [...this.state.tokens, entry] });
    return token;
  }

  hasToken(token) {
    const hash = sha256(token);
    return this.state.tokens.some((entry) => entry.hash === hash);
  }

  removeToken(token) {
    const hash = sha256(token);
    this.#commit({ tokens: this.state.tokens.filter((entry) => entry.hash !== hash) });
  }
}

export const isExpired = (route) => route.expiresAt !== null && Date.parse(route.expiresAt) <= Date.now();
export const isActive = (route) => route.enabled && !isExpired(route);

function randomSubdomain(target) {
  return `p${parseTarget(target).port}-${crypto.randomBytes(3).toString('hex')}`;
}

const FIELDS = new Set([
  'subdomain', 'target', 'description', 'enabled', 'hostHeader', 'insecureTls', 'auth', 'expiresIn',
]);

/** API girdisini doğrulayıp yayına uygulanacak alanlara çevirir. */
async function routeChanges(input, current) {
  const unknown = Object.keys(input).filter((key) => !FIELDS.has(key));
  if (unknown.length) throw new UserError(`Bilinmeyen alan: ${unknown.join(', ')}`);

  const changes = {};
  if (input.subdomain !== undefined) changes.subdomain = parseSubdomain(input.subdomain);
  if (input.target !== undefined) {
    const target = parseTarget(input.target);
    if (!target.host) throw new UserError('Hedefte IP adresi eksik. Örnek: 192.168.1.20:3000');
    Object.assign(changes, target);
  }
  if (input.description !== undefined) changes.description = String(input.description).trim().slice(0, 200);
  for (const key of ['enabled', 'insecureTls']) {
    if (input[key] === undefined) continue;
    if (typeof input[key] !== 'boolean') throw new UserError(`"${key}" true veya false olmalı.`);
    changes[key] = input[key];
  }
  if (input.hostHeader !== undefined) {
    if (!['preserve', 'target'].includes(input.hostHeader)) {
      throw new UserError('"hostHeader" değeri "preserve" veya "target" olmalı.');
    }
    changes.hostHeader = input.hostHeader;
  }
  if (input.expiresIn !== undefined) {
    changes.expiresAt = input.expiresIn ? new Date(Date.now() + parseDuration(input.expiresIn)).toISOString() : null;
  }
  if (input.auth !== undefined) changes.auth = await routeAuth(input.auth, current.auth);
  return changes;
}

async function routeAuth(input, current) {
  if (input === null) return null;
  const username = String(input.username || current?.username || 'dev').trim();
  if (username.includes(':')) throw new UserError('Kullanıcı adı ":" içeremez.');
  if (!input.password) {
    if (current) return { ...current, username };
    throw new UserError('Parola koruması için parola gerekli.');
  }
  if (String(input.password).length < 6) throw new UserError('Yayın parolası en az 6 karakter olmalı.');
  return { username, passwordHash: await hashPassword(String(input.password)) };
}
