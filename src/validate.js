import net from 'node:net';

/** Kullanıcıya olduğu gibi gösterilebilen hata. */
export class UserError extends Error {
  constructor(message, status = 400) {
    super(message);
    this.status = status;
  }
}

const LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;

export function parseSubdomain(value) {
  const label = String(value ?? '').trim().toLowerCase();
  if (!LABEL.test(label)) {
    throw new UserError(
      'Subdomain yalnızca a-z, 0-9 ve tire içerebilir, nokta içeremez, en fazla 63 karakter olabilir.',
    );
  }
  return label;
}

export function parseDomain(value) {
  const domain = String(value ?? '').trim().toLowerCase().replace(/^\*\./, '').replace(/\.$/, '');
  const labels = domain.split('.');
  if (labels.length < 2 || domain.length > 190 || !labels.every((l) => LABEL.test(l))) {
    throw new UserError(`Geçersiz alan adı: "${value}"`);
  }
  return domain;
}

/**
 * "3000", "192.168.1.20:3000", "https://nas.lan:8443" ve "[fe80::1]:80" biçimlerini kabul eder.
 * Yalnızca port verilirse host null döner.
 */
export function parseTarget(value) {
  const text = String(value ?? '').trim();
  const bad = () =>
    new UserError(`Geçersiz hedef: "${text}". Örnek: 192.168.1.20:3000 veya https://192.168.1.20:8443`);

  if (/^\d+$/.test(text)) return { protocol: 'http', host: null, port: parsePort(text) };

  const match = /^(?:(https?):\/\/)?(\[[0-9a-f:.]+\]|[a-z0-9._-]+)(?::(\d+))?\/?$/i.exec(text);
  if (!match) throw bad();
  const protocol = (match[1] ?? 'http').toLowerCase();
  const host = match[2].replace(/^\[|\]$/g, '').toLowerCase();
  if (match[2].startsWith('[') ? !net.isIPv6(host) : /^[\d.]+$/.test(host) && !net.isIPv4(host)) throw bad();
  // Şema da port da yoksa tahmin yürütmek yerine portu iste.
  if (!match[3] && !match[1]) throw new UserError(`Hedefte port eksik: "${text}". Örnek: ${text}:3000`);
  return { protocol, host, port: match[3] ? parsePort(match[3]) : protocol === 'https' ? 443 : 80 };
}

function parsePort(text) {
  const port = Number(text);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new UserError(`Geçersiz port: ${text}. 1 ile 65535 arasında olmalı.`);
  }
  return port;
}

export function formatHostPort(host, port) {
  return `${host.includes(':') ? `[${host}]` : host}:${port}`;
}

export function formatTarget({ protocol, host, port }) {
  return `${protocol}://${formatHostPort(host, port)}`;
}

const UNITS = { m: 60_000, h: 3_600_000, d: 86_400_000 };

export function parseDuration(value) {
  const match = /^(\d{1,5})\s*([mhd])$/.exec(String(value).trim().toLowerCase());
  if (!match || Number(match[1]) === 0) {
    throw new UserError(`Geçersiz süre: "${value}". Örnek: 30m, 2h, 7d`);
  }
  return Number(match[1]) * UNITS[match[2]];
}
