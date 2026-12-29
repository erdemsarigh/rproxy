import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { parseArgs } from 'node:util';
import { HELP, describeError, t } from './messages.js';
import { DEFAULT_SERVER, Tunnel, TunnelError, getAccount } from './tunnel.js';

const OPTIONS = {
  name: { type: 'string', short: 'n' },
  user: { type: 'string', short: 'u' },
  password: { type: 'string', short: 'p' },
  'host-header': { type: 'string' },
  help: { type: 'boolean', short: 'h' },
  version: { type: 'boolean', short: 'v' },
};

const server = () => process.env.RPROXY_SERVER || DEFAULT_SERVER;

export async function main(argv) {
  try {
    const { values, positionals } = parseArgs({ args: argv, options: OPTIONS, allowPositionals: true });
    if (values.version) {
      console.log(JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version);
      return 0;
    }
    const [first] = positionals;
    if (values.help || !first || first === 'help') {
      console.log(HELP);
      return values.help || first ? 0 : 1;
    }
    if (first === 'login') return await login(positionals[1]);
    if (first === 'logout') return logout();
    if (first === 'account') return await account();
    if (positionals.length > 1) throw new TunnelError('usage', t(`Unexpected argument: ${positionals[1]}`, `Fazladan değer: ${positionals[1]}`));
    return await publish(first, values);
  } catch (err) {
    if (!(err instanceof TunnelError) && !err.code?.startsWith('ERR_PARSE_ARGS')) throw err;
    console.error(`${t('Error', 'Hata')}: ${describeError(err)}`);
    return 1;
  }
}

async function publish(text, values) {
  const target = parseTarget(text);
  const hostHeader = values['host-header'];
  if (hostHeader !== undefined && !['target', 'preserve'].includes(hostHeader)) {
    throw new TunnelError('usage', t('--host-header must be "target" or "preserve".', '--host-header "target" veya "preserve" olmalı.'));
  }
  let password = values.password ?? (process.env.RPROXY_PASSWORD || undefined);
  if (values.user !== undefined && password === undefined) {
    if (!process.stdin.isTTY) throw new TunnelError('usage', t('--user needs --password.', '--user ile birlikte --password gerekli.'));
    password = await askSecret(t('Password for visitors', 'Ziyaretçi parolası'));
  }

  const tunnel = new Tunnel({
    ...target, name: values.name, key: readKey(), device: readDevice(), username: values.user, password, hostHeader, server: server(),
  });
  const local = `${target.protocol}://${target.host.includes(':') ? `[${target.host}]` : target.host}:${target.port}`;
  let shownUrl = null;
  tunnel.on('connected', ({ url, plan }) => {
    if (url === shownUrl) return console.log(t('Connected again.', 'Yeniden bağlandı.'));
    if (shownUrl) console.log(t('Connected again, the address has changed.', 'Yeniden bağlandı, adres değişti.'));
    shownUrl = url;
    console.log(`\n  ${url}  ->  ${local}\n`);
    if (password === undefined) {
      console.log(t('  Anyone with this address can open it. To ask for a password: --password <password>', '  Bu adresi bilen herkes açabilir. Parola istemek için: --password <parola>'));
    } else {
      console.log(t(`  Visitors need the password. Username: ${values.user ?? 'dev'}`, `  Ziyaretçiden parola istenir. Kullanıcı adı: ${values.user ?? 'dev'}`));
    }
    if (plan?.maxRequests) {
      console.log(t('  Browser visitors first see a warning page; API calls and webhooks do not.', '  Tarayıcıyla gelenler önce bir uyarı sayfası görür; API çağrıları ve webhook\'lar görmez.'));
      console.log(`  ${describePlan(plan)}`);
    }
    console.log(t('  Press Ctrl+C to stop.\n', '  Kapatmak için Ctrl+C.\n'));
  });
  tunnel.on('disconnected', () => console.error(t('Connection lost, reconnecting...', 'Bağlantı koptu, yeniden bağlanılıyor...')));
  let warnedAt = 0;
  tunnel.on('local-error', (err) => {
    if (Date.now() - warnedAt < 10_000) return;
    warnedAt = Date.now();
    const reason = err.code ?? err.message;
    console.error(t(`Cannot connect to ${local} (${reason}). Is your app running?`, `${local} adresine bağlanılamadı (${reason}). Uygulamanız çalışıyor mu?`));
  });
  const ended = new Promise((resolve, reject) => tunnel.on('closed', (err) => (err ? reject(err) : resolve(0))));
  ended.catch(() => {});
  process.once('SIGINT', () => tunnel.close()).once('SIGTERM', () => tunnel.close());
  await tunnel.start();
  return ended;
}

export function parseTarget(text) {
  const bad = () => new TunnelError('usage', t(`Not a port or address: ${text}. Example: npx rproxy-app 3000`, `Port veya adres değil: ${text}. Örnek: npx rproxy-app 3000`));
  if (/^\d+$/.test(text)) text = `localhost:${text}`;
  const match = /^(?:(https?):\/\/)?(\[[0-9a-f:.]+\]|[a-z0-9._-]+)(?::(\d+))?\/?$/i.exec(text);
  if (!match || (!match[1] && !match[3])) throw bad();
  const protocol = (match[1] ?? 'http').toLowerCase();
  const port = match[3] ? Number(match[3]) : protocol === 'https' ? 443 : 80;
  if (port < 1 || port > 65535) throw bad();
  return { protocol, host: match[2].replace(/^\[|\]$/g, ''), port };
}

// --- Üyelik anahtarı ---

const keyFile = () => path.join(process.env.XDG_CONFIG_HOME || path.join(os.homedir(), '.config'), 'rproxy-app', 'config.json');

function readConfig() {
  try {
    return JSON.parse(fs.readFileSync(keyFile(), 'utf8'));
  } catch (err) {
    if (err.code === 'ENOENT') return {};
    throw new TunnelError('config', `${keyFile()}: ${err.message}`);
  }
}

function writeConfig(config) {
  fs.mkdirSync(path.dirname(keyFile()), { recursive: true, mode: 0o700 });
  fs.writeFileSync(keyFile(), `${JSON.stringify(config, null, 2)}\n`, { mode: 0o600 });
}

function readKey() {
  if (process.env.RPROXY_KEY) return process.env.RPROXY_KEY;
  const saved = readConfig();
  // Anahtarı, alındığı sunucudan başkasına gönderme.
  return saved.server === server() ? saved.key : undefined;
}

/** Bu bilgisayara hep aynı adresin verilmesini sağlayan rastgele kimlik. */
function readDevice() {
  const config = readConfig();
  if (!config.device) {
    config.device = crypto.randomBytes(32).toString('base64url');
    try {
      writeConfig(config);
    } catch {
      return undefined; // Yazılamayan ev dizini yayını engellemesin; yalnızca adres kalıcı olmaz.
    }
  }
  // Sunuculardan biri, diğerindeki adresimizi alamasın.
  return crypto.createHash('sha256').update(`${server()}|${config.device}`).digest('base64url');
}

async function login(argument) {
  const key = (argument ?? (process.stdin.isTTY ? await askSecret(t('Membership key', 'Üyelik anahtarı')) : '')).trim();
  if (!/^[\x21-\x7e]+$/.test(key)) throw new TunnelError('bad_key', '');
  const info = await getAccount(key, server());
  writeConfig({ ...readConfig(), server: server(), key });
  printAccount(info);
  return 0;
}

function logout() {
  const { key, server: _, ...config } = readConfig();
  if (key) writeConfig(config);
  console.log(t('The key was removed from this computer.', 'Anahtar bu bilgisayardan silindi.'));
  return 0;
}

async function account() {
  const key = readKey();
  if (!key) throw new TunnelError('usage', t('No key saved. Run: npx rproxy-app login <key>', 'Kayıtlı anahtar yok. Girmek için: npx rproxy-app login <anahtar>'));
  printAccount(await getAccount(key, server()));
  return 0;
}

function printAccount({ email, paid, paidUntil, names, plan }) {
  const until = paid && paidUntil ? ` (${new Date(paidUntil).toLocaleDateString()})` : '';
  console.log(`${email}: ${paid ? t('paid member', 'paralı üye') : t('free member', 'ücretsiz üye')}${until}`);
  if (plan?.maxRequests) console.log(describePlan(plan));
  if (names.length) console.log(`${t('Your names', 'Adlarınız')}: ${names.join(', ')}`);
}

function describePlan({ requests, bytes, maxRequests, maxBytes, resetsAt }) {
  const number = (value) => value.toLocaleString(t('en', 'tr'));
  const size = (value) => (value < 2 ** 30 ? `${number(Math.round(value / 2 ** 20))} MB` : `${number(Math.round(value / 2 ** 27) / 8)} GB`);
  const day = new Date(resetsAt).toLocaleDateString(t('en', 'tr'), { day: 'numeric', month: 'long', timeZone: 'UTC' });
  return t(
    `Free plan this month: ${number(requests)} of ${number(maxRequests)} requests, ${size(bytes)} of ${size(maxBytes)}. Resets on ${day}.`,
    `Ücretsiz plan, bu ay: ${number(requests)} / ${number(maxRequests)} istek, ${size(bytes)} / ${size(maxBytes)}. Yenilenme: ${day}.`,
  );
}

function askSecret(question) {
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    rl.on('SIGINT', () => process.exit(130));
    rl.question(`${question}: `, (answer) => {
      rl.close();
      process.stdout.write('\n');
      resolve(answer);
    });
    // Yazılanı ekranda gösterme.
    rl._writeToOutput = () => {};
  });
}
