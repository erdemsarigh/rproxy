import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import path from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import acme from 'acme-client';
import { Cloudflare } from './cloudflare.js';
import { writeJson } from './config.js';

const CHECK_EVERY_MS = 6 * 3600_000;
// Let's Encrypt allows 5 failed attempts per hour; these intervals stay below that.
const RETRY_MS = [5 * 60_000, 30 * 60_000, 2 * 3600_000, 6 * 3600_000];

/** Gets, stores and renews the wildcard certificate with DNS-01. Emits { key, cert } as "certificate". */
export class CertificateManager extends EventEmitter {
  constructor(config) {
    super();
    this.config = config;
    this.name = `*.${config.domain}`;
    const issuer = crypto.createHash('sha256').update(config.acme.directoryUrl).digest('hex').slice(0, 8);
    const dir = path.join(config.dataDir, 'certs');
    // Keep certificates and accounts from the test server apart from the real ones.
    this.certFile = path.join(dir, `${config.domain}-${issuer}.json`);
    this.accountFile = path.join(dir, `account-${issuer}.json`);
    this.failures = 0;
    this.status = { state: 'pending', name: this.name, expiresAt: null, renewAt: null, error: null };
  }

  start() {
    const saved = this.#load();
    if (saved) this.#use(saved);
    this.#tick();
  }

  stop() {
    this.stopped = true;
    clearTimeout(this.timer);
  }

  async #tick() {
    if (!this.current || Date.now() >= Date.parse(this.status.renewAt)) await this.renew().catch(() => {});
    if (this.stopped) return;
    const delay = this.failures ? RETRY_MS[Math.min(this.failures, RETRY_MS.length) - 1] : CHECK_EVERY_MS;
    this.timer = setTimeout(() => this.#tick(), delay).unref();
  }

  /** Concurrent calls share a single renewal. */
  renew() {
    this.pending ??= this.#issue().finally(() => (this.pending = null));
    return this.pending;
  }

  async #issue() {
    this.status = { ...this.status, state: this.current ? 'renewing' : 'issuing', error: null };
    console.log(`[tls] requesting a certificate for ${this.name}`);
    try {
      const issued = await this.#order();
      writeJson(this.certFile, issued);
      this.failures = 0;
      this.#use(issued);
      console.log(`[tls] certificate ready, expires: ${this.status.expiresAt}`);
    } catch (err) {
      this.failures++;
      this.status = { ...this.status, state: this.current ? 'valid' : 'error', error: err.message };
      console.error(`[tls] could not get a certificate: ${err.message}`);
      throw err;
    }
  }

  async #order() {
    const { domain, acme: settings, cloudflare } = this.config;
    const cf = new Cloudflare(cloudflare.apiToken);
    // acme-client turns network errors into an unclear message, so check access ourselves first.
    await fetch(settings.directoryUrl, { signal: AbortSignal.timeout(15_000) }).catch((err) => {
      throw new Error(`Could not reach the ACME server (${settings.directoryUrl}): ${err.cause?.message ?? err.message}`);
    });
    const account = await this.#account();
    const client = new acme.Client({ directoryUrl: settings.directoryUrl, ...account });
    const [key, csr] = await acme.crypto.createCsr(
      { altNames: [this.name] },
      await acme.crypto.createPrivateEcdsaKey(),
    );
    let removeTxt;
    const cert = await client.auto({
      csr,
      email: settings.email || undefined,
      termsOfServiceAgreed: true,
      challengePriority: ['dns-01'],
      // DNS caches on the local network can mislead, so we wait for propagation ourselves below.
      skipChallengeVerification: true,
      challengeCreateFn: async (_authz, _challenge, value) => {
        const name = `_acme-challenge.${domain}`;
        removeTxt = await cf.addTxt(domain, name, value);
        await waitForTxt(name, value);
      },
      challengeRemoveFn: async () => {
        await removeTxt?.().catch((err) => console.warn(`[tls] could not delete the TXT record: ${err.message}`));
      },
    });
    // Store the account URL too; without it acme-client tries to update the account with empty data on every renewal and is rejected.
    writeJson(this.accountFile, { accountKey: account.accountKey, accountUrl: client.getAccountUrl() });
    return { key: key.toString(), cert: cert.toString() };
  }

  async #account() {
    try {
      return JSON.parse(fs.readFileSync(this.accountFile, 'utf8'));
    } catch (err) {
      if (err.code !== 'ENOENT') throw err;
      return { accountKey: (await acme.crypto.createPrivateEcdsaKey()).toString() };
    }
  }

  #load() {
    try {
      const saved = JSON.parse(fs.readFileSync(this.certFile, 'utf8'));
      return Date.parse(new crypto.X509Certificate(saved.cert).validTo) > Date.now() ? saved : null;
    } catch (err) {
      if (err.code !== 'ENOENT') console.warn(`[tls] could not read the saved certificate: ${err.message}`);
      return null;
    }
  }

  #use(issued) {
    const { validFrom, validTo } = new crypto.X509Certificate(issued.cert);
    const from = Date.parse(validFrom);
    const to = Date.parse(validTo);
    this.current = issued;
    this.status = {
      state: 'valid',
      name: this.name,
      expiresAt: new Date(to).toISOString(),
      // Two thirds of the lifetime instead of a fixed number of days, because lifetimes are getting shorter.
      renewAt: new Date(from + ((to - from) * 2) / 3).toISOString(),
      error: null,
    };
    this.emit('certificate', issued);
  }
}

/** Waits up to 90 seconds for the record to appear on public resolvers. */
async function waitForTxt(name, value) {
  const resolver = new dns.Resolver({ timeout: 3_000, tries: 1 });
  resolver.setServers((process.env.RPROXY_DNS_SERVERS || '1.1.1.1,8.8.8.8').split(','));
  const deadline = Date.now() + 90_000;
  while (Date.now() < deadline) {
    const records = await resolver.resolveTxt(name).catch(() => []);
    if (records.some((chunks) => chunks.join('') === value)) return;
    await sleep(3_000);
  }
  console.warn(`[tls] ${name} did not appear within 90 seconds, trying anyway`);
}
