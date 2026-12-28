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
// Let's Encrypt saatte 5 başarısız denemeye izin verir; aralıklar bunun altında kalır.
const RETRY_MS = [5 * 60_000, 30 * 60_000, 2 * 3600_000, 6 * 3600_000];

/** Wildcard sertifikayı DNS-01 ile alır, saklar ve yeniler. "certificate" olayıyla { key, cert } yayınlar. */
export class CertificateManager extends EventEmitter {
  constructor(config) {
    super();
    this.config = config;
    this.name = `*.${config.domain}`;
    // Tünel kurulumunda tanıtım sayfası alan adının kökünde durur; aynı sertifika onu da kapsasın.
    this.names = config.tunnel?.enabled ? [this.name, config.domain] : [this.name];
    const issuer = crypto.createHash('sha256').update(config.acme.directoryUrl).digest('hex').slice(0, 8);
    const dir = path.join(config.dataDir, 'certs');
    // Test sunucusundan alınan sertifika ve hesap, gerçek olanla karışmasın.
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

  /** Aynı anda gelen istekler tek yenilemeyi paylaşır. */
  renew() {
    this.pending ??= this.#issue().finally(() => (this.pending = null));
    return this.pending;
  }

  async #issue() {
    this.status = { ...this.status, state: this.current ? 'renewing' : 'issuing', error: null };
    console.log(`[tls] ${this.name} için sertifika isteniyor`);
    try {
      const issued = await this.#order();
      writeJson(this.certFile, issued);
      this.failures = 0;
      this.#use(issued);
      console.log(`[tls] sertifika hazır, bitiş: ${this.status.expiresAt}`);
    } catch (err) {
      this.failures++;
      this.status = { ...this.status, state: this.current ? 'valid' : 'error', error: err.message };
      console.error(`[tls] sertifika alınamadı: ${err.message}`);
      throw err;
    }
  }

  async #order() {
    const { domain, acme: settings, cloudflare } = this.config;
    const cf = new Cloudflare(cloudflare.apiToken);
    // acme-client ağ hatasını anlaşılmaz bir mesaja çevirdiği için erişimi önce kendimiz deniyoruz.
    await fetch(settings.directoryUrl, { signal: AbortSignal.timeout(15_000) }).catch((err) => {
      throw new Error(`ACME sunucusuna ulaşılamadı (${settings.directoryUrl}): ${err.cause?.message ?? err.message}`);
    });
    const account = await this.#account();
    const client = new acme.Client({ directoryUrl: settings.directoryUrl, ...account });
    const [key, csr] = await acme.crypto.createCsr(
      { altNames: this.names },
      await acme.crypto.createPrivateEcdsaKey(),
    );
    const removers = [];
    const cert = await client.auto({
      csr,
      email: settings.email || undefined,
      termsOfServiceAgreed: true,
      challengePriority: ['dns-01'],
      // Yerel ağdaki DNS önbelleği yanıltabileceği için yayılmayı aşağıda kendimiz bekliyoruz.
      skipChallengeVerification: true,
      challengeCreateFn: async (_authz, _challenge, value) => {
        const name = `_acme-challenge.${domain}`;
        removers.push(await cf.addTxt(domain, name, value));
        await waitForTxt(name, value);
      },
      challengeRemoveFn: async () => {
        await removers.pop()?.().catch((err) => console.warn(`[tls] TXT kaydı silinemedi: ${err.message}`));
      },
    });
    // Hesap adresi de saklanır; yoksa acme-client her yenilemede hesabı boş veriyle güncellemeye çalışıp reddedilir.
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
      if (err.code !== 'ENOENT') console.warn(`[tls] kayıtlı sertifika okunamadı: ${err.message}`);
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
      // Sertifika ömürleri kısaldığı için sabit gün yerine ömrün üçte ikisi.
      renewAt: new Date(from + ((to - from) * 2) / 3).toISOString(),
      error: null,
    };
    this.emit('certificate', issued);
  }
}

/** Kayıt herkese açık çözümleyicide görünene kadar en fazla 90 saniye bekler. */
async function waitForTxt(name, value) {
  const resolver = new dns.Resolver({ timeout: 3_000, tries: 1 });
  resolver.setServers((process.env.RPROXY_DNS_SERVERS || '1.1.1.1,8.8.8.8').split(','));
  const deadline = Date.now() + 90_000;
  while (Date.now() < deadline) {
    const records = await resolver.resolveTxt(name).catch(() => []);
    if (records.some((chunks) => chunks.join('') === value)) return;
    await sleep(3_000);
  }
  console.warn(`[tls] ${name} kaydı 90 saniyede görünmedi, yine de deneniyor`);
}
