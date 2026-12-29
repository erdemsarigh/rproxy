import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { UserError } from './validate.js';

export const homeDir = () => path.resolve(process.env.RPROXY_HOME || path.join(os.homedir(), '.rproxy'));
export const configPath = () => path.join(homeDir(), 'config.json');

export function defaultConfig(mode) {
  return {
    domain: '',
    // "caddy": 443'ü Caddy tutar, RProxy arkasında düz HTTP dinler.
    // "standalone": RProxy 443'ü kendisi dinler ve wildcard sertifikayı kendisi alır.
    mode,
    publicIp: null,
    proxy: {
      bind: '0.0.0.0',
      httpPort: mode === 'caddy' ? 8088 : 80,
      httpsPort: 443,
      // X-Forwarded-For başlığına güvenilecek ağlar: IP/CIDR, "loopback", "private", "cloudflare".
      trustedProxies: mode === 'caddy' ? ['loopback', 'private'] : [],
    },
    admin: {
      bind: '0.0.0.0',
      port: 7080,
      allowedNetworks: ['loopback', 'private'],
      allowPublic: false,
    },
    // Dışarıdaki kullanıcıların kendi localhost portlarını rproxy-app ile yayınlaması.
    // free*: ücretsiz planın aynı anda açık tünel, aylık istek ve aylık bayt sınırı. maxPerMember ve maxNames paralı üye için.
    tunnel: {
      enabled: false, host: 'tunnel', freeTunnels: 3, freeRequests: 20_000, freeBytes: 1024 ** 3, maxPerMember: 10, maxNames: 5, maxTotal: 500,
    },
    cloudflare: { apiToken: '' },
    acme: { email: '', directoryUrl: 'https://acme-v02.api.letsencrypt.org/directory' },
  };
}

export function loadConfig() {
  let raw;
  try {
    raw = fs.readFileSync(configPath(), 'utf8');
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
    throw new UserError(`Ayar dosyası yok: ${configPath()}. Önce "rproxy init" çalıştırın.`);
  }
  let saved;
  try {
    saved = JSON.parse(raw);
  } catch (err) {
    throw new UserError(`${configPath()} geçerli JSON değil: ${err.message}`);
  }
  if (!['caddy', 'standalone'].includes(saved.mode)) {
    throw new UserError(`${configPath()}: "mode" değeri "caddy" veya "standalone" olmalı.`);
  }
  const base = defaultConfig(saved.mode);
  const config = { ...base, ...saved };
  for (const key of ['proxy', 'admin', 'tunnel', 'cloudflare', 'acme']) config[key] = { ...base[key], ...saved[key] };
  if (process.env.RPROXY_CF_TOKEN) config.cloudflare.apiToken = process.env.RPROXY_CF_TOKEN;
  config.dataDir = homeDir();
  return config;
}

/** Yarım yazılmış dosya bırakmamak için geçici dosyaya yazıp yeniden adlandırır. */
function writePrivateFile(file, content) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, content, { mode: 0o600 });
  fs.renameSync(tmp, file);
}

export const writeJson = (file, value) => writePrivateFile(file, `${JSON.stringify(value, null, 2)}\n`);
