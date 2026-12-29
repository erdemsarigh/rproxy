import { UserError } from './validate.js';

const API = process.env.RPROXY_CF_API || 'https://api.cloudflare.com/client/v4';

export class Cloudflare {
  constructor(apiToken) {
    if (!apiToken) throw new UserError('No Cloudflare API token is set.');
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
      throw new UserError(`Could not reach the Cloudflare API: ${err.cause?.message ?? err.message}`, 502);
    }
    const data = await response.json().catch(() => null);
    if (!response.ok || !data?.success) {
      const reason = data?.errors?.map((e) => e.message).join('; ') || `HTTP ${response.status}`;
      throw new UserError(`Cloudflare rejected the request: ${reason}`, 502);
    }
    return data.result;
  }

  /** Finds the zone, such as example.com for dev.example.com. */
  async zoneId(domain) {
    if (this.zone) return this.zone;
    const labels = domain.split('.');
    for (let i = 0; i <= labels.length - 2; i++) {
      const name = labels.slice(i).join('.');
      const [zone] = await this.#call('GET', `/zones?name=${encodeURIComponent(name)}`);
      if (zone) return (this.zone = zone.id);
    }
    throw new UserError(`No Cloudflare zone found for "${domain}". Does the token have access to it?`, 502);
  }

  /** Creates the *.domain A record. Changes a record that points to a different IP only with force. */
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
        throw new UserError(`${name} already has a record (${summary}). To change it to ${ip}, run "rproxy dns sync --force".`, 409);
      }
      if (existing.length > 1) throw new UserError(`${name} has more than one record (${summary}). Fix this in the Cloudflare dashboard.`, 409);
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
