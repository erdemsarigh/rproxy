import { UserError } from './validate.js';

const API = process.env.RPROXY_CF_API || 'https://api.cloudflare.com/client/v4';

export class Cloudflare {
  constructor(apiToken) {
    if (!apiToken) throw new UserError('Cloudflare API anahtarı tanımlı değil.');
    this.apiToken = apiToken;
  }

  async #call(method, path, body) {
    let response;
    try {
      response = await fetch(`${API}${path}`, {
        method,
        headers: { authorization: `Bearer ${this.apiToken}`, 'content-type': 'application/json' },
        body: body && JSON.stringify(body),
        signal: AbortSignal.timeout(20_000),
      });
    } catch (err) {
      throw new UserError(`Cloudflare API'sine ulaşılamadı: ${err.cause?.message ?? err.message}`, 502);
    }
    const data = await response.json().catch(() => null);
    if (!response.ok || !data?.success) {
      const reason = data?.errors?.map((e) => e.message).join('; ') || `HTTP ${response.status}`;
      throw new UserError(`Cloudflare isteği reddedildi: ${reason}`, 502);
    }
    return data.result;
  }

  /** dev.example.com için example.com zone'unu bulur. */
  async zoneId(domain) {
    if (this.zone) return this.zone;
    const labels = domain.split('.');
    for (let i = 0; i <= labels.length - 2; i++) {
      const name = labels.slice(i).join('.');
      const [zone] = await this.#call('GET', `/zones?name=${encodeURIComponent(name)}`);
      if (zone) return (this.zone = zone.id);
    }
    throw new UserError(`"${domain}" için Cloudflare zone'u bulunamadı. Anahtarın bu zone'a yetkisi var mı?`, 502);
  }

  /** *.domain A kaydını oluşturur. Farklı bir IP'ye giden kaydı yalnızca force ile değiştirir. */
  async ensureWildcard(domain, ip, { force = false } = {}) {
    const zone = await this.zoneId(domain);
    const name = `*.${domain}`;
    const records = await this.#call('GET', `/zones/${zone}/dns_records?name=${encodeURIComponent(name)}`);
    const existing = records.filter((r) => ['A', 'AAAA', 'CNAME'].includes(r.type));
    if (existing.length === 1 && existing[0].type === 'A' && existing[0].content === ip) {
      return { action: 'unchanged', name, ip };
    }
    if (existing.length) {
      const summary = existing.map((r) => `${r.type} ${r.content}`).join(', ');
      if (!force) {
        throw new UserError(`${name} kaydı zaten var (${summary}). ${ip} yapmak için "rproxy dns sync --force" kullanın.`, 409);
      }
      if (existing.length > 1) throw new UserError(`${name} için birden fazla kayıt var (${summary}). Cloudflare panelinden düzeltin.`, 409);
      await this.#call('PATCH', `/zones/${zone}/dns_records/${existing[0].id}`, { type: 'A', name, content: ip });
      return { action: 'updated', name, ip };
    }
    await this.#call('POST', `/zones/${zone}/dns_records`, {
      type: 'A', name, content: ip, ttl: 1, proxied: false, comment: 'RProxy',
    });
    return { action: 'created', name, ip };
  }

  async addTxt(domain, name, content) {
    const zone = await this.zoneId(domain);
    const record = await this.#call('POST', `/zones/${zone}/dns_records`, { type: 'TXT', name, content: `"${content}"`, ttl: 60 });
    return () => this.#call('DELETE', `/zones/${zone}/dns_records/${record.id}`);
  }
}
