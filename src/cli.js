import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { parseArgs } from 'node:util';
import { caddySnippet } from './caddyfile.js';
import { Cloudflare } from './cloudflare.js';
import { configPath, defaultConfig, homeDir, loadConfig, writeJson } from './config.js';
import { ask, askSecret } from './prompt.js';
import { checkAdminPassword } from './secrets.js';
import { startServer } from './server.js';
import { Store } from './store.js';
import { UserError, formatHostPort, formatTarget, parseDomain, parseTarget } from './validate.js';

const HELP = `RProxy: yerel uygulamaları HTTPS subdomain olarak internete açar

Yayınlama
  rproxy expose <hedef> [seçenekler]   Yeni yayın aç
      <hedef>: 3000 (bu makine), 192.168.1.20:3000 veya https://192.168.1.20:8443
      -n, --name <ad>          Subdomain (verilmezse rastgele)
      -p, --password <parola>  Ziyaretçiden parola iste
      -u, --user <ad>          Parola ile birlikte kullanıcı adı (varsayılan: dev)
      -e, --expires <süre>     Süre dolunca kapat: 30m, 2h, 7d
      -d, --description <not>  Açıklama
          --host-header target Uygulamaya kendi adresini Host olarak gönder (Vite vb.)
          --insecure           Hedefin HTTPS sertifikasını doğrulama
  rproxy list                          Yayınları listele
  rproxy update <ad> [seçenekler]      expose seçenekleri + --target, --no-password, --no-expires, --secure
  rproxy enable|disable <ad>           Yayını aç / kapat
  rproxy remove <ad>                   Yayını sil
  rproxy logs [ad]                     Son istekler

Kurulum
  rproxy init                          Sunucuyu ilk kez ayarla
  rproxy serve                         Sunucuyu çalıştır
  rproxy caddy [--host <ip>]           Caddyfile'a eklenecek bölümü yazdır (tünel hizmetinde: [--site <klasör>])
  rproxy login <http://sunucu:7080>    Bu makinedeki CLI'ı sunucuya bağla
  rproxy logout                        Bağlantıyı kaldır
  rproxy status                        Sertifika ve DNS durumu
  rproxy dns sync [--force]            Cloudflare'de *.domain A kaydını oluştur
  rproxy cert renew                    Sertifikayı hemen yenile
  rproxy passwd                        Yönetim parolasını değiştir
  rproxy reset-password                Parola unutulduysa, sunucuda ve servis kapalıyken

Tünel hizmeti (init --tunnel ile kurulan sunucuda; kullanıcılar rproxy-app ile bağlanır)
  rproxy member list                   Üyeler
  rproxy member add <e-posta> [--paid | --paid-for 30d]
                                       Üye ekle ve anahtarını göster (anahtar bir kez görünür)
  rproxy member update <e-posta> [--paid | --paid-for 30d | --free] [--new-key]
  rproxy member remove <e-posta>       Üyeyi sil, adlarını serbest bırak
  rproxy member release <ad>           Ayrılmış bir adı serbest bırak
  rproxy tunnel list                   Açık tüneller
  rproxy tunnel close <ad> [--block]   Tüneli kapat, istenirse açan IP adresini engelle
  rproxy tunnel blocked                Engelli IP adresleri
  rproxy tunnel unblock <ip>           Engeli kaldır

list, logs, status ve expose komutlarında --json kullanılabilir.
`;

const routeOptions = {
  name: { type: 'string', short: 'n' },
  password: { type: 'string', short: 'p' },
  user: { type: 'string', short: 'u' },
  expires: { type: 'string', short: 'e' },
  description: { type: 'string', short: 'd' },
  'host-header': { type: 'string' },
  insecure: { type: 'boolean' },
};
const json = { json: { type: 'boolean' } };

const COMMANDS = {
  init: [init, {
    domain: { type: 'string' }, mode: { type: 'string' }, 'public-ip': { type: 'string' },
    'cf-token': { type: 'string' }, email: { type: 'string' }, password: { type: 'string' },
    staging: { type: 'boolean' }, force: { type: 'boolean' }, tunnel: { type: 'boolean' },
    'http-port': { type: 'string' }, 'admin-port': { type: 'string' },
  }],
  serve: [serve, {}],
  caddy: [caddy, { host: { type: 'string' }, site: { type: 'string' } }],
  login: [login, { password: { type: 'string' } }],
  logout: [logout, {}],
  expose: [expose, { ...routeOptions, ...json }],
  list: [list, json],
  update: [update, {
    ...routeOptions, target: { type: 'string' }, 'no-password': { type: 'boolean' }, 'no-expires': { type: 'boolean' },
    secure: { type: 'boolean' },
  }],
  enable: [(args) => toggle(args, true), {}],
  disable: [(args) => toggle(args, false), {}],
  remove: [remove, {}],
  logs: [logs, json],
  status: [status, json],
  dns: [dnsSync, { force: { type: 'boolean' } }],
  cert: [certRenew, {}],
  member: [member, {
    paid: { type: 'boolean' }, 'paid-for': { type: 'string' }, free: { type: 'boolean' }, 'new-key': { type: 'boolean' }, ...json,
  }],
  tunnel: [tunnel, { block: { type: 'boolean' }, ...json }],
  passwd: [passwd, {}],
  'reset-password': [resetPassword, { password: { type: 'string' } }],
};
const ALIASES = { ls: 'list', rm: 'remove', add: 'expose' };

export async function main(argv) {
  const [first, ...rest] = argv;
  if (!first || ['help', '--help', '-h'].includes(first) || rest.includes('--help')) {
    console.log(HELP);
    return first ? 0 : 1;
  }
  const [run, options] = COMMANDS[ALIASES[first] ?? first] ?? [];
  if (!run) {
    console.error(`Bilinmeyen komut: ${first}. Komutlar için: rproxy help`);
    return 1;
  }
  try {
    const { values, positionals } = parseArgs({ args: rest, options, allowPositionals: true });
    await run({ values, positionals });
    return 0;
  } catch (err) {
    if (!(err instanceof UserError) && !err.code?.startsWith('ERR_PARSE_ARGS')) throw err;
    console.error(`Hata: ${err.message}`);
    return 1;
  }
}

// --- Sunucu tarafı ---

async function init({ values }) {
  if (fs.existsSync(configPath()) && !values.force) {
    throw new UserError(`${configPath()} zaten var. Baştan ayarlamak için --force ekleyin (yayınlar korunur).`);
  }
  const interactive = Boolean(process.stdin.isTTY);
  const get = async (option, question, fallback, secret) => {
    if (values[option] !== undefined) return values[option];
    if (!interactive) return fallback;
    return secret ? askSecret(question) : ask(question, fallback);
  };

  const domain = parseDomain(await get('domain', 'Alan adı (yayınlar bunun altında açılır, ör. dev.example.com)', ''));
  if (interactive && !values.mode) {
    console.log("\n  caddy       443'ü mevcut Caddy tutar, RProxy arkasında çalışır\n  standalone  RProxy 443'ü kendisi dinler (Cloudflare API anahtarı gerekir)\n");
  }
  const mode = await get('mode', 'Çalışma biçimi', 'caddy');
  if (!['caddy', 'standalone'].includes(mode)) throw new UserError('Çalışma biçimi "caddy" veya "standalone" olmalı.');
  const publicIp = await get('public-ip', 'Statik IP adresiniz (boş bırakılabilir)', '');
  if (publicIp && !net.isIPv4(publicIp)) throw new UserError(`Geçersiz IPv4 adresi: ${publicIp}`);
  const optional = mode === 'caddy' ? ', isteğe bağlı' : '';
  const apiToken = await get('cf-token', `Cloudflare API anahtarı (Zone:Read + DNS:Edit${optional})`, '', true);
  if (values.tunnel && !apiToken && !process.env.RPROXY_CF_TOKEN) {
    throw new UserError('Tünel hizmetinde wildcard sertifika için Cloudflare API anahtarı gerekir.');
  }
  if (mode === 'standalone' && !apiToken && !process.env.RPROXY_CF_TOKEN) {
    throw new UserError('standalone biçiminde wildcard sertifika için Cloudflare API anahtarı gerekir.');
  }
  const email = mode === 'standalone' ? await get('email', "Let's Encrypt için e-posta (isteğe bağlı)", '') : '';
  const password = checkAdminPassword(values.password ?? (interactive ? await newPassword('Yönetim parolası') : ''));

  const config = defaultConfig(mode);
  Object.assign(config, { domain, publicIp: publicIp || null });
  config.cloudflare.apiToken = apiToken;
  if (values.tunnel) config.tunnel.enabled = true;
  if (values['http-port']) config.proxy.httpPort = parseTarget(values['http-port']).port;
  if (values['admin-port']) config.admin.port = parseTarget(values['admin-port']).port;
  config.acme.email = email;
  if (values.staging) config.acme.directoryUrl = 'https://acme-staging-v02.api.letsencrypt.org/directory';

  const store = new Store(homeDir());
  await store.setPassword(password);
  writeJson(configPath(), config);
  writeJson(clientPath(), { url: `http://127.0.0.1:${config.admin.port}`, token: store.addToken(os.hostname()) });
  console.log(`\nAyarlar yazıldı: ${configPath()}`);

  if (apiToken && publicIp) {
    try {
      printDns(await new Cloudflare(apiToken).ensureWildcard(domain, publicIp));
    } catch (err) {
      if (!(err instanceof UserError)) throw err;
      console.warn(`DNS kaydı ayarlanamadı: ${err.message}`);
    }
  } else {
    console.log(`DNS: ${values.tunnel ? `${domain} ve ` : ''}*.${domain} için statik IP'nize giden ${values.tunnel ? 'birer' : 'bir'} A kaydı ekleyin.`);
  }
  if (mode === 'caddy') console.log(`\nCaddyfile'a eklenecekler:\n\n${caddySnippet(config)}`);
  console.log('Sunucuyu başlatmak için: rproxy serve');
}

async function serve() {
  const config = loadConfig();
  const server = await startServer(config);
  console.log(`RProxy çalışıyor: *.${config.domain}`);
  console.log(`  proxy   ${config.mode === 'caddy' ? `http://${config.proxy.bind}:${server.ports.http} (Caddy arkasında)` : `https :${server.ports.https}, http :${server.ports.http}`}`);
  console.log(`  yönetim http://${config.admin.bind === '0.0.0.0' ? lanAddress() : config.admin.bind}:${server.ports.admin}`);
  const stop = async () => {
    await server.close();
    process.exit(0);
  };
  process.once('SIGINT', stop).once('SIGTERM', stop);
}

function lanAddress() {
  const all = Object.values(os.networkInterfaces()).flat();
  return all.find((a) => a.family === 'IPv4' && !a.internal)?.address ?? '127.0.0.1';
}

function caddy({ values }) {
  console.log(caddySnippet(loadConfig(), values.host, values.site));
}

async function resetPassword({ values }) {
  const config = loadConfig();
  if (await isListening(config.admin.port)) throw new UserError('Önce RProxy servisini durdurun.');
  const store = new Store(config.dataDir);
  await store.setPassword(checkAdminPassword(values.password ?? (await newPassword('Yeni yönetim parolası'))));
  writeJson(clientPath(), { url: `http://127.0.0.1:${config.admin.port}`, token: store.addToken(os.hostname()) });
  console.log('Parola değişti. Diğer makinelerde "rproxy login" yeniden gerekli.');
}

function isListening(port) {
  return new Promise((resolve) => {
    const socket = net.connect({ port, host: '127.0.0.1' });
    socket.once('connect', () => resolve(true)).once('error', () => resolve(false));
    socket.once('connect', () => socket.destroy());
  });
}

async function newPassword(label) {
  const password = checkAdminPassword(await askSecret(`${label} (en az 10 karakter)`));
  if ((await askSecret('Tekrar')) !== password) throw new UserError('Parolalar aynı değil.');
  return password;
}

// --- API istemcisi ---

const clientPath = () => path.join(homeDir(), 'cli.json');

function client() {
  try {
    return JSON.parse(fs.readFileSync(clientPath(), 'utf8'));
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
    throw new UserError('CLI bir sunucuya bağlı değil. Örnek: rproxy login http://192.168.1.10:7080');
  }
}

async function api(method, pathname, body, { url, token } = client()) {
  let response;
  try {
    response = await fetch(new URL(pathname, url), {
      method,
      headers: { ...(token && { authorization: `Bearer ${token}` }), ...(method !== 'GET' && { 'content-type': 'application/json' }) },
      body: method === 'GET' ? undefined : JSON.stringify(body ?? {}),
    });
  } catch (err) {
    throw new UserError(`${url} adresine ulaşılamadı (${err.cause?.code ?? err.message}). RProxy çalışıyor mu?`);
  }
  const data = await response.json().catch(() => null);
  if (response.status === 401) throw new UserError(`Oturum geçersiz. Yeniden bağlanın: rproxy login ${url}`);
  if (!response.ok) throw new UserError(data?.error ?? `Sunucu HTTP ${response.status} döndürdü.`);
  return data;
}

function required(positionals, what) {
  if (!positionals[0]) throw new UserError(`${what} gerekli. Yardım: rproxy help`);
  return positionals[0];
}

async function login({ values, positionals }) {
  const input = required(positionals, 'Sunucu adresi');
  const url = /^https?:\/\//.test(input) ? input : `http://${input}`;
  if (!URL.canParse(url)) throw new UserError(`Geçersiz adres: ${input}`);
  const password = values.password ?? (await askSecret('Yönetim parolası'));
  const { token, domain } = await api('POST', '/api/login', { password, cli: true, label: os.hostname() }, { url });
  writeJson(clientPath(), { url, token });
  console.log(`Bağlandı: *.${domain}`);
}

async function logout() {
  await api('POST', '/api/logout');
  fs.rmSync(clientPath());
  console.log('Bağlantı kaldırıldı.');
}

/** Yalnızca port verilince hedef bu makinedir: sunucuya giderken kullandığımız yerel adres. */
async function resolveOwnTarget(text) {
  const target = parseTarget(text);
  if (target.host) return text;
  const { hostname, port, protocol } = new URL(client().url);
  const address = await new Promise((resolve, reject) => {
    const socket = net.connect({ host: hostname.replace(/^\[|\]$/g, ''), port: Number(port) || (protocol === 'https:' ? 443 : 80) });
    socket.once('connect', () => {
      resolve(socket.localAddress.replace(/^::ffff:/, ''));
      socket.destroy();
    });
    socket.once('error', (err) => reject(new UserError(`RProxy sunucusuna ulaşılamadı: ${err.message}`)));
  });
  return formatHostPort(address, target.port);
}

function routeInput(values) {
  const input = {};
  if (values.name !== undefined) input.subdomain = values.name;
  if (values.description !== undefined) input.description = values.description;
  if (values.expires !== undefined) input.expiresIn = values.expires;
  if (values['host-header'] !== undefined) input.hostHeader = values['host-header'];
  if (values.insecure) input.insecureTls = true;
  if (values.password !== undefined || values.user !== undefined) {
    input.auth = { username: values.user, password: values.password };
  }
  return input;
}

async function expose({ values, positionals }) {
  const target = await resolveOwnTarget(required(positionals, 'Hedef'));
  const route = await api('POST', '/api/routes', { ...routeInput(values), target });
  if (values.json) return console.log(JSON.stringify(route, null, 2));
  console.log(`${route.url}  ->  ${route.target}`);
  if (route.expiresAt) console.log(`Kapanış: ${new Date(route.expiresAt).toLocaleString('tr-TR')}`);
  if (!route.auth) console.log('Bu adres internetteki herkese açık. Parola eklemek için: rproxy update ' + `${route.subdomain} -p <parola>`);
  await warnIfDown(route);
}

async function warnIfDown(route) {
  const { ok } = (await api('GET', `/api/health?route=${route.id}`))[route.id];
  if (ok) return;
  console.warn(`Uyarı: sunucu ${formatHostPort(route.host, route.port)} adresine bağlanamıyor. Uygulama çalışıyor mu,`
    + ' yalnızca localhost yerine 0.0.0.0 dinliyor mu ve güvenlik duvarı porta izin veriyor mu?');
}

async function update({ values, positionals }) {
  const input = routeInput(values);
  if (values.target) input.target = await resolveOwnTarget(values.target);
  if (values.secure) input.insecureTls = false;
  if (values['no-password']) input.auth = null;
  if (values['no-expires']) input.expiresIn = null;
  if (!Object.keys(input).length) throw new UserError('Değiştirilecek bir seçenek verin. Yardım: rproxy help');
  const route = await api('PATCH', routePath(positionals), input);
  console.log(`Güncellendi: ${route.url}  ->  ${route.target}`);
  await warnIfDown(route);
}

const routePath = (positionals) => `/api/routes/${encodeURIComponent(required(positionals, 'Yayın adı'))}`;

async function toggle({ positionals }, enabled) {
  const route = await api('PATCH', routePath(positionals), { enabled });
  console.log(`${enabled ? 'Açıldı' : 'Kapatıldı'}: ${route.url}`);
  if (enabled && route.expired) console.warn('Uyarı: yayının süresi dolmuş. Uzatmak için: rproxy update ' + `${route.subdomain} --expires 2h`);
}

async function remove({ positionals }) {
  const route = await api('DELETE', routePath(positionals));
  console.log(`Silindi: ${route.url}`);
}

async function list({ values }) {
  const [routes, health] = await Promise.all([api('GET', '/api/routes'), api('GET', '/api/health')]);
  if (values.json) return console.log(JSON.stringify(routes.map((r) => ({ ...r, reachable: health[r.id]?.ok ?? null })), null, 2));
  if (!routes.length) return console.log('Yayın yok. Örnek: rproxy expose 192.168.1.20:3000 --name demo');
  printTable(['ADRES', 'HEDEF', 'DURUM', 'PAROLA', 'KAPANIŞ'], routes.map((r) => [
    r.url,
    formatTarget(r),
    r.expired ? 'süresi doldu' : !r.enabled ? 'kapalı' : health[r.id]?.ok ? 'yayında' : 'hedef yanıtsız',
    r.auth ? r.auth.username : '-',
    r.expiresAt ? new Date(r.expiresAt).toLocaleString('tr-TR') : '-',
  ]));
}

async function logs({ values, positionals }) {
  const query = positionals[0] ? `?route=${encodeURIComponent(positionals[0])}` : '';
  const entries = (await api('GET', `/api/logs${query}`)).toReversed();
  if (values.json) return console.log(JSON.stringify(entries, null, 2));
  if (!entries.length) return console.log('Henüz istek yok.');
  for (const e of entries) {
    console.log(`${new Date(e.time).toLocaleTimeString('tr-TR')}  ${e.status}  ${e.method.padEnd(6)} ${e.host}${e.path}  ${e.ms} ms  ${e.ip}`);
  }
}

async function status({ values }) {
  const [info, dns] = await Promise.all([api('GET', '/api/status'), api('GET', '/api/dns')]);
  if (values.json) return console.log(JSON.stringify({ ...info, dns }, null, 2));
  console.log(`Alan adı    *.${info.domain}`);
  console.log(`Biçim       ${info.mode === 'caddy' ? "Caddy arkasında" : 'tek başına'}`);
  console.log(`DNS         ${describeDns(dns)}`);
  const cert = info.certificate;
  console.log(`Sertifika   ${!cert ? "Caddy yönetiyor" : cert.expiresAt ? `geçerli, bitiş ${new Date(cert.expiresAt).toLocaleDateString('tr-TR')}` : cert.state === 'error' ? 'alınamadı' : 'alınıyor'}`);
  if (cert?.error) console.log(`            ${cert.error}`);
}

function describeDns(dns) {
  if (dns.error === 'missing') return 'wildcard kaydı yok';
  if (dns.error) return 'denetlenemedi (DNS sunucusuna ulaşılamadı)';
  return dns.ok ? `tamam (${dns.addresses.join(', ')})` : `farklı adrese gidiyor: ${dns.addresses.join(', ')} (beklenen ${dns.expected})`;
}

async function dnsSync({ values, positionals }) {
  if (positionals[0] !== 'sync') throw new UserError('Kullanım: rproxy dns sync [--force]');
  printDns(await api('POST', '/api/dns/sync', { force: Boolean(values.force) }));
}

function printDns({ action, name, ip }) {
  const verb = { created: 'oluşturuldu', updated: 'güncellendi', unchanged: 'zaten doğru' }[action];
  console.log(`DNS: ${name} -> ${ip} ${verb}.`);
}

async function certRenew({ positionals }) {
  if (positionals[0] !== 'renew') throw new UserError('Kullanım: rproxy cert renew');
  console.log('Sertifika isteniyor, bu bir iki dakika sürebilir...');
  const cert = await api('POST', '/api/cert/renew');
  console.log(`Sertifika hazır, bitiş ${new Date(cert.expiresAt).toLocaleDateString('tr-TR')}.`);
}

async function member({ values, positionals: [action, who] }) {
  const input = {};
  if (values.paid) input.paid = true;
  if (values['paid-for']) input.paidFor = values['paid-for'];
  if (values.free) input.paid = false;
  if (action === 'list') {
    const members = await api('GET', '/api/members');
    if (values.json) return console.log(JSON.stringify(members, null, 2));
    if (!members.length) return console.log('Üye yok. Eklemek için: rproxy member add <e-posta> --paid-for 30d');
    return printTable(['E-POSTA', 'ÜYELİK', 'ADLAR'], members.map((m) => [m.email, describePlan(m), m.names.join(', ') || '-']));
  }
  required([who], action === 'release' ? 'Ad' : 'E-posta');
  const url = `/api/members/${encodeURIComponent(who)}`;
  if (action === 'add') return printMember(await api('POST', '/api/members', { email: who, ...input }));
  if (action === 'update') {
    if (values['new-key']) input.newKey = true;
    if (!Object.keys(input).length) throw new UserError('Değiştirilecek bir seçenek verin: --paid, --paid-for, --free, --new-key');
    return printMember(await api('PATCH', url, input));
  }
  if (action === 'remove') {
    await api('DELETE', url);
    return console.log(`Silindi: ${who}`);
  }
  if (action === 'release') {
    await api('DELETE', `/api/names/${encodeURIComponent(who)}`);
    return console.log(`Serbest: ${who}`);
  }
  throw new UserError('Kullanım: rproxy member list|add|update|remove|release');
}

const describePlan = (m) =>
  !m.paid ? 'ücretsiz' : !m.active ? 'süresi doldu' : m.paidUntil ? `paralı, bitiş ${new Date(m.paidUntil).toLocaleDateString('tr-TR')}` : 'paralı, süresiz';

function printMember(m) {
  console.log(`${m.email}: ${describePlan(m)}`);
  if (m.key) console.log(`Anahtar (bir daha gösterilmez): ${m.key}\nÜye şunu çalıştırmalı: npx rproxy-app login <anahtar>`);
}

async function tunnel({ values, positionals: [action, what] }) {
  if (action === 'list') {
    const tunnels = await api('GET', '/api/tunnels');
    if (values.json) return console.log(JSON.stringify(tunnels, null, 2));
    if (!tunnels.length) return console.log('Açık tünel yok.');
    return printTable(['ADRES', 'ÜYE', 'IP', 'PAROLA', 'İSTEK', 'BU AY', 'AÇILIŞ'], tunnels.map((t) => [
      t.url, t.member ?? '-', t.ip, t.auth ? t.auth.username : '-', String(t.requests),
      `${t.usage.requests} istek, ${Math.floor(t.usage.bytes / 2 ** 20)} MB`, new Date(t.openedAt).toLocaleString('tr-TR'),
    ]));
  }
  if (action === 'blocked') return console.log((await api('GET', '/api/blocked')).join('\n') || 'Engelli adres yok.');
  required([what], action === 'unblock' ? 'IP adresi' : 'Tünel adı');
  if (action === 'close') {
    const closed = await api('DELETE', `/api/tunnels/${encodeURIComponent(what)}`, { block: Boolean(values.block) });
    return console.log(`Kapatıldı: ${closed.url}${values.block ? ` (${closed.ip} engellendi)` : ''}`);
  }
  if (action === 'unblock') {
    await api('DELETE', `/api/blocked/${encodeURIComponent(what)}`);
    return console.log(`Engel kalktı: ${what}`);
  }
  throw new UserError('Kullanım: rproxy tunnel list|close|blocked|unblock');
}

async function passwd() {
  const { url } = client();
  const current = await askSecret('Şimdiki parola');
  const next = await newPassword('Yeni parola');
  await api('POST', '/api/password', { current, next });
  const { token } = await api('POST', '/api/login', { password: next, cli: true, label: os.hostname() }, { url });
  writeJson(clientPath(), { url, token });
  console.log('Parola değişti. Diğer oturumlar kapatıldı.');
}

function printTable(header, rows) {
  const widths = header.map((h, i) => Math.max(h.length, ...rows.map((r) => r[i].length)));
  for (const row of [header, ...rows]) console.log(row.map((cell, i) => cell.padEnd(widths[i])).join('  ').trimEnd());
}
