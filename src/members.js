import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { writeJson } from './config.js';
import { randomToken, sha256 } from './secrets.js';
import { UserError, parseDuration, parseSubdomain } from './validate.js';

/** Üyelik bitince ad hemen başkasına geçmez; eski bağlantılar yabancı bir siteye çıkmasın. */
const NAME_GRACE_MS = 30 * 86_400_000;

export const isPaid = (member) =>
  Boolean(member?.paid) && (member.paidUntil === null || Date.parse(member.paidUntil) > Date.now());

/**
 * rproxy.app üyeleri ve ayırdıkları adlar. state.json biçimi Rust sürümüyle ortak olduğu için ayrı dosyada durur.
 */
export class Members {
  constructor(dataDir) {
    this.file = path.join(dataDir, 'members.json');
    this.state = { members: [], names: {}, blockedIps: [] };
    try {
      Object.assign(this.state, JSON.parse(fs.readFileSync(this.file, 'utf8')));
    } catch (err) {
      if (err.code !== 'ENOENT') throw new UserError(`${this.file} okunamadı: ${err.message}`);
    }
  }

  #commit(changes) {
    const next = { ...this.state, ...changes };
    writeJson(this.file, next);
    this.state = next;
  }

  get list() {
    return this.state.members;
  }

  byId(id) {
    return this.state.members.find((m) => m.id === id) ?? null;
  }

  byKey(key) {
    const hash = sha256(key);
    return this.state.members.find((m) => m.keyHash === hash) ?? null;
  }

  find(idOrEmail) {
    const key = String(idOrEmail).toLowerCase();
    const member = this.state.members.find((m) => m.id === key || m.email === key);
    if (!member) throw new UserError(`Üye bulunamadı: ${idOrEmail}`, 404);
    return member;
  }

  /** Anahtar yalnızca burada, bir kez döner; diskte özeti durur. */
  add({ email, ...input }) {
    const address = String(email ?? '').trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+$/.test(address)) throw new UserError('Geçerli bir e-posta gerekli.');
    if (this.state.members.some((m) => m.email === address)) throw new UserError(`${address} zaten üye.`, 409);
    const key = `rpx_${randomToken()}`;
    const member = {
      id: crypto.randomUUID(),
      email: address,
      keyHash: sha256(key),
      paid: false,
      paidUntil: null,
      createdAt: new Date().toISOString(),
      ...planChanges(input),
    };
    this.#commit({ members: [...this.state.members, member] });
    return { member, key };
  }

  update(idOrEmail, { newKey, ...input }) {
    const member = { ...this.find(idOrEmail), ...planChanges(input) };
    const key = newKey === true ? `rpx_${randomToken()}` : undefined;
    if (key) member.keyHash = sha256(key);
    this.#commit({ members: this.state.members.map((m) => (m.id === member.id ? member : m)) });
    return { member, key };
  }

  remove(idOrEmail) {
    const member = this.find(idOrEmail);
    this.#commit({
      members: this.state.members.filter((m) => m !== member),
      names: Object.fromEntries(Object.entries(this.state.names).filter(([, id]) => id !== member.id)),
    });
    return member;
  }

  namesOf(member) {
    return Object.keys(this.state.names).filter((name) => this.state.names[name] === member.id);
  }

  /** Ad başka bir üyeye ayrılmış mı? Süresi 30 günden önce bitmiş üyenin adı serbesttir. */
  ownerOf(name) {
    const owner = Object.hasOwn(this.state.names, name) ? this.byId(this.state.names[name]) : null;
    if (!owner) return null;
    const lapsed = owner.paid && owner.paidUntil !== null && Date.parse(owner.paidUntil) + NAME_GRACE_MS < Date.now();
    return lapsed ? null : owner;
  }

  /** Adı ilk kullanan paralı üyeye ayırır. */
  claim(name, member, maxNames) {
    const owner = this.ownerOf(name);
    if (owner && owner.id !== member.id) return 'name_taken';
    if (owner) return null;
    if (this.namesOf(member).length >= maxNames) return 'too_many_names';
    this.#commit({ names: { ...this.state.names, [name]: member.id } });
    return null;
  }

  releaseName(value) {
    const name = parseSubdomain(value);
    if (!Object.hasOwn(this.state.names, name)) throw new UserError(`Ayrılmış böyle bir ad yok: ${name}`, 404);
    const { [name]: _, ...names } = this.state.names;
    this.#commit({ names });
  }

  isBlocked(ip) {
    return this.state.blockedIps.includes(ip);
  }

  block(ip) {
    if (!this.isBlocked(ip)) this.#commit({ blockedIps: [...this.state.blockedIps, ip] });
  }

  unblock(ip) {
    if (!this.isBlocked(ip)) throw new UserError(`Engelli değil: ${ip}`, 404);
    this.#commit({ blockedIps: this.state.blockedIps.filter((other) => other !== ip) });
  }
}

function planChanges(input) {
  const unknown = Object.keys(input).filter((key) => !['paid', 'paidFor'].includes(key));
  if (unknown.length) throw new UserError(`Bilinmeyen alan: ${unknown.join(', ')}`);
  if (input.paid !== undefined && typeof input.paid !== 'boolean') throw new UserError('"paid" true veya false olmalı.');
  if (input.paidFor) return { paid: true, paidUntil: new Date(Date.now() + parseDuration(input.paidFor)).toISOString() };
  // Süresiz: açıkça "paid": true verildiğinde.
  return input.paid === undefined ? {} : { paid: input.paid, paidUntil: null };
}
