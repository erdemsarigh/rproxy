import crypto from 'node:crypto';
import { promisify } from 'node:util';
import { UserError } from './validate.js';

const scrypt = promisify(crypto.scrypt);

export const randomToken = () => crypto.randomBytes(32).toString('base64url');
export const sha256 = (text) => crypto.createHash('sha256').update(text).digest('hex');

export function safeEqual(a, b) {
  return crypto.timingSafeEqual(crypto.createHash('sha256').update(a).digest(), crypto.createHash('sha256').update(b).digest());
}

export async function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const key = await scrypt(password, salt, 32);
  return `scrypt$${salt.toString('base64url')}$${key.toString('base64url')}`;
}

export async function verifyPassword(password, stored) {
  const [, salt, key] = String(stored).split('$');
  if (!salt || !key) return false;
  const actual = await scrypt(password, Buffer.from(salt, 'base64url'), 32);
  return crypto.timingSafeEqual(actual, Buffer.from(key, 'base64url'));
}

export function checkAdminPassword(password) {
  if (typeof password !== 'string' || password.length < 10) {
    throw new UserError('The admin password must be at least 10 characters.');
  }
  return password;
}

/** Limits password attempts per address. */
export class FailureLimiter {
  #failures = new Map();

  constructor({ max = 10, windowMs = 5 * 60_000 } = {}) {
    this.max = max;
    this.windowMs = windowMs;
  }

  blocked(key) {
    const entry = this.#failures.get(key);
    if (!entry) return false;
    if (Date.now() > entry.resetAt) {
      this.#failures.delete(key);
      return false;
    }
    return entry.count >= this.max;
  }

  fail(key) {
    if (this.#failures.size > 10_000) this.#failures.clear();
    const entry = this.#failures.get(key);
    if (entry && Date.now() <= entry.resetAt) entry.count++;
    else this.#failures.set(key, { count: 1, resetAt: Date.now() + this.windowMs });
  }

  clear(key) {
    this.#failures.delete(key);
  }
}
