import fs from 'node:fs';
import path from 'node:path';
import { writeJson } from './config.js';
import { UserError } from './validate.js';

/** Ücretsiz planın aylık kullanım sayaçları (istek ve veri). Takvim ayı (UTC) başında sıfırlanır. */
export class Usage {
  constructor(dataDir, { freeRequests, freeBytes }) {
    this.file = path.join(dataDir, 'usage.json');
    this.limits = { requests: freeRequests, bytes: freeBytes };
    let saved = { month: '', used: {} };
    try {
      saved = JSON.parse(fs.readFileSync(this.file, 'utf8'));
    } catch (err) {
      if (err.code !== 'ENOENT') throw new UserError(`${this.file} okunamadı: ${err.message}`);
    }
    this.month = saved.month;
    /** sahip -> { requests, bytes } */
    this.counters = new Map(Object.entries(saved.used).map(([key, [requests, bytes]]) => [key, { requests, bytes }]));
    this.written = JSON.stringify(saved);
    this.roll();
  }

  meter(owners, free) {
    const counters = owners.map((owner) => {
      if (!this.counters.has(owner)) this.counters.set(owner, { requests: 0, bytes: 0 });
      return this.counters.get(owner);
    });
    return new Meter(counters, this.limits, free);
  }

  /** Açık tüneller sayaçlarını tuttuğu için sayaçlar yerinde sıfırlanır. */
  roll(now = new Date()) {
    const month = now.toISOString().slice(0, 7);
    if (month === this.month) return;
    for (const counter of this.counters.values()) counter.requests = counter.bytes = 0;
    this.month = month;
  }

  save() {
    const used = [...this.counters].filter(([, c]) => c.requests || c.bytes).map(([key, c]) => [key, [c.requests, c.bytes]]);
    const next = { month: this.month, used: Object.fromEntries(used) };
    const text = JSON.stringify(next);
    if (text === this.written) return;
    writeJson(this.file, next);
    this.written = text;
  }
}

/** Bir tünelin kullanımını, sahibini tanımlayan bütün sayaçlara birden yazar. */
class Meter {
  constructor(counters, limits, free) {
    this.counters = counters;
    this.limits = limits;
    /** Sınırlar ve ziyaretçiye gösterilen uyarı sayfası yalnızca ücretsiz planda uygulanır. */
    this.free = free;
  }

  get requests() {
    return Math.max(...this.counters.map((c) => c.requests));
  }

  get bytes() {
    return Math.max(...this.counters.map((c) => c.bytes));
  }

  get exceeded() {
    return this.free && (this.requests >= this.limits.requests || this.bytes >= this.limits.bytes);
  }

  add(field, amount) {
    for (const counter of this.counters) counter[field] += amount;
  }

  describe() {
    const now = new Date();
    return {
      requests: this.requests,
      bytes: this.bytes,
      maxRequests: this.free ? this.limits.requests : null,
      maxBytes: this.free ? this.limits.bytes : null,
      resetsAt: new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 1, 1)).toISOString(),
    };
  }
}
