import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { UserError } from './validate.js';

export const homeDir = () => path.resolve(process.env.RPROXY_HOME || path.join(os.homedir(), '.rproxy'));
export const configPath = () => path.join(homeDir(), 'config.json');

export function defaultConfig(mode) {
  return {
    domain: '',
    // "caddy": Caddy holds port 443 and RProxy listens on plain HTTP behind it.
    // "standalone": RProxy listens on 443 itself and gets its own wildcard certificate.
    mode,
    publicIp: null,
    proxy: {
      bind: '0.0.0.0',
      httpPort: mode === 'caddy' ? 8088 : 80,
      httpsPort: 443,
      // Networks whose X-Forwarded-For header is trusted: IP/CIDR, "loopback", "private", "cloudflare".
      trustedProxies: mode === 'caddy' ? ['loopback', 'private'] : [],
    },
    admin: {
      bind: '0.0.0.0',
      port: 7080,
      allowedNetworks: ['loopback', 'private'],
      allowPublic: false,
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
    throw new UserError(`No configuration file: ${configPath()}. Run "rproxy init" first.`);
  }
  let saved;
  try {
    saved = JSON.parse(raw);
  } catch (err) {
    throw new UserError(`${configPath()} is not valid JSON: ${err.message}`);
  }
  if (!['caddy', 'standalone'].includes(saved.mode)) {
    throw new UserError(`${configPath()}: "mode" must be "caddy" or "standalone".`);
  }
  const base = defaultConfig(saved.mode);
  const config = { ...base, ...saved };
  for (const key of ['proxy', 'admin', 'cloudflare', 'acme']) config[key] = { ...base[key], ...saved[key] };
  if (process.env.RPROXY_CF_TOKEN) config.cloudflare.apiToken = process.env.RPROXY_CF_TOKEN;
  config.dataDir = homeDir();
  return config;
}

/** Writes to a temporary file and renames it, so that no half-written file is left behind. */
function writePrivateFile(file, content) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, content, { mode: 0o600 });
  fs.renameSync(tmp, file);
}

export const writeJson = (file, value) => writePrivateFile(file, `${JSON.stringify(value, null, 2)}\n`);
