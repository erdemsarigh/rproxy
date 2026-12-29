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

const HELP = `RProxy: publish local apps on the internet as HTTPS subdomains

Publishing
  rproxy expose <target> [options]     Publish an app
      <target>: 3000 (this machine), 192.168.1.20:3000 or https://192.168.1.20:8443
      -n, --name <name>        Subdomain (random if omitted)
      -p, --password <pass>    Ask visitors for a password
      -u, --user <name>        Username that goes with the password (default: dev)
      -e, --expires <time>     Close after this time: 30m, 2h, 7d
      -d, --description <text> A note shown in the panel
          --host-header target Send the app its own address as Host (for Vite etc.)
          --insecure           Do not verify the target's HTTPS certificate
  rproxy list                          List published apps
  rproxy update <name> [options]       expose options + --target, --no-password, --no-expires, --secure
  rproxy enable|disable <name>         Turn an app on / off
  rproxy remove <name>                 Delete a published app
  rproxy logs [name]                   Recent requests

Setup
  rproxy init                          Configure the server for the first time
  rproxy serve                         Run the server
  rproxy caddy [--host <ip>]           Print the section to add to your Caddyfile
  rproxy login <http://server:7080>    Connect this machine's CLI to a server
  rproxy logout                        Disconnect
  rproxy status                        Certificate and DNS status
  rproxy dns sync [--force]            Create the *.domain A record in Cloudflare
  rproxy cert renew                    Renew the certificate now
  rproxy passwd                        Change the admin password
  rproxy reset-password                For a forgotten password: on the server, with the service stopped

list, logs, status and expose accept --json.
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
    staging: { type: 'boolean' }, force: { type: 'boolean' },
  }],
  serve: [serve, {}],
  caddy: [caddy, { host: { type: 'string' } }],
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
    console.error(`Unknown command: ${first}. For a list of commands: rproxy help`);
    return 1;
  }
  try {
    const { values, positionals } = parseArgs({ args: rest, options, allowPositionals: true });
    await run({ values, positionals });
    return 0;
  } catch (err) {
    if (!(err instanceof UserError) && !err.code?.startsWith('ERR_PARSE_ARGS')) throw err;
    console.error(`Error: ${err.message}`);
    return 1;
  }
}

// --- Server side ---

async function init({ values }) {
  if (fs.existsSync(configPath()) && !values.force) {
    throw new UserError(`${configPath()} already exists. Add --force to configure it again (published apps are kept).`);
  }
  const interactive = Boolean(process.stdin.isTTY);
  const get = async (option, question, fallback, secret) => {
    if (values[option] !== undefined) return values[option];
    if (!interactive) return fallback;
    return secret ? askSecret(question) : ask(question, fallback);
  };

  const domain = parseDomain(await get('domain', 'Domain (apps are published under it, e.g. dev.example.com)', ''));
  if (interactive && !values.mode) {
    console.log("\n  caddy       Your existing Caddy holds port 443, RProxy runs behind it\n  standalone  RProxy listens on 443 itself (needs a Cloudflare API token)\n");
  }
  const mode = await get('mode', 'Mode', 'caddy');
  if (!['caddy', 'standalone'].includes(mode)) throw new UserError('The mode must be "caddy" or "standalone".');
  const publicIp = await get('public-ip', 'Your static IP address (can be left empty)', '');
  if (publicIp && !net.isIPv4(publicIp)) throw new UserError(`Invalid IPv4 address: ${publicIp}`);
  const optional = mode === 'caddy' ? ', optional' : '';
  const apiToken = await get('cf-token', `Cloudflare API token (Zone:Read + DNS:Edit${optional})`, '', true);
  if (mode === 'standalone' && !apiToken && !process.env.RPROXY_CF_TOKEN) {
    throw new UserError('standalone mode needs a Cloudflare API token for the wildcard certificate.');
  }
  const email = mode === 'standalone' ? await get('email', "Email for Let's Encrypt (optional)", '') : '';
  const password = checkAdminPassword(values.password ?? (interactive ? await newPassword('Admin password') : ''));

  const config = defaultConfig(mode);
  Object.assign(config, { domain, publicIp: publicIp || null });
  config.cloudflare.apiToken = apiToken;
  config.acme.email = email;
  if (values.staging) config.acme.directoryUrl = 'https://acme-staging-v02.api.letsencrypt.org/directory';

  const store = new Store(homeDir());
  await store.setPassword(password);
  writeJson(configPath(), config);
  writeJson(clientPath(), { url: `http://127.0.0.1:${config.admin.port}`, token: store.addToken(os.hostname()) });
  console.log(`\nConfiguration written: ${configPath()}`);

  if (apiToken && publicIp) {
    try {
      printDns(await new Cloudflare(apiToken).ensureWildcard(domain, publicIp));
    } catch (err) {
      if (!(err instanceof UserError)) throw err;
      console.warn(`Could not set the DNS record: ${err.message}`);
    }
  } else {
    console.log(`DNS: add an A record for *.${domain} that points to your static IP.`);
  }
  if (mode === 'caddy') console.log(`\nAdd to your Caddyfile:\n\n${caddySnippet(config)}`);
  console.log('To start the server: rproxy serve');
}

async function serve() {
  const config = loadConfig();
  const server = await startServer(config);
  console.log(`RProxy is running: *.${config.domain}`);
  console.log(`  proxy   ${config.mode === 'caddy' ? `http://${config.proxy.bind}:${server.ports.http} (behind Caddy)` : `https :${server.ports.https}, http :${server.ports.http}`}`);
  console.log(`  admin   http://${config.admin.bind === '0.0.0.0' ? lanAddress() : config.admin.bind}:${server.ports.admin}`);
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
  console.log(caddySnippet(loadConfig(), values.host));
}

async function resetPassword({ values }) {
  const config = loadConfig();
  if (await isListening(config.admin.port)) throw new UserError('Stop the RProxy service first.');
  const store = new Store(config.dataDir);
  await store.setPassword(checkAdminPassword(values.password ?? (await newPassword('New admin password'))));
  writeJson(clientPath(), { url: `http://127.0.0.1:${config.admin.port}`, token: store.addToken(os.hostname()) });
  console.log('Password changed. Run "rproxy login" again on your other machines.');
}

function isListening(port) {
  return new Promise((resolve) => {
    const socket = net.connect({ port, host: '127.0.0.1' });
    socket.once('connect', () => resolve(true)).once('error', () => resolve(false));
    socket.once('connect', () => socket.destroy());
  });
}

async function newPassword(label) {
  const password = checkAdminPassword(await askSecret(`${label} (at least 10 characters)`));
  if ((await askSecret('Repeat')) !== password) throw new UserError('The passwords do not match.');
  return password;
}

// --- API client ---

const clientPath = () => path.join(homeDir(), 'cli.json');

function client() {
  try {
    return JSON.parse(fs.readFileSync(clientPath(), 'utf8'));
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
    throw new UserError('The CLI is not connected to a server. Example: rproxy login http://192.168.1.10:7080');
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
    throw new UserError(`Could not reach ${url} (${err.cause?.code ?? err.message}). Is RProxy running?`);
  }
  const data = await response.json().catch(() => null);
  if (response.status === 401) throw new UserError(`The session is not valid. Connect again: rproxy login ${url}`);
  if (!response.ok) throw new UserError(data?.error ?? `The server returned HTTP ${response.status}.`);
  return data;
}

function required(positionals, what) {
  if (!positionals[0]) throw new UserError(`${what} is required. Help: rproxy help`);
  return positionals[0];
}

async function login({ values, positionals }) {
  const input = required(positionals, 'A server address');
  const url = /^https?:\/\//.test(input) ? input : `http://${input}`;
  if (!URL.canParse(url)) throw new UserError(`Invalid address: ${input}`);
  const password = values.password ?? (await askSecret('Admin password'));
  const { token, domain } = await api('POST', '/api/login', { password, cli: true, label: os.hostname() }, { url });
  writeJson(clientPath(), { url, token });
  console.log(`Connected: *.${domain}`);
}

async function logout() {
  await api('POST', '/api/logout');
  fs.rmSync(clientPath());
  console.log('Disconnected.');
}

/** With only a port, the target is this machine: the local address we use to reach the server. */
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
    socket.once('error', (err) => reject(new UserError(`Could not reach the RProxy server: ${err.message}`)));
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
  const target = await resolveOwnTarget(required(positionals, 'A target'));
  const route = await api('POST', '/api/routes', { ...routeInput(values), target });
  if (values.json) return console.log(JSON.stringify(route, null, 2));
  console.log(`${route.url}  ->  ${route.target}`);
  if (route.expiresAt) console.log(`Expires: ${new Date(route.expiresAt).toLocaleString('en-GB')}`);
  if (!route.auth) console.log(`Anyone on the internet can open this address. To add a password: rproxy update ${route.subdomain} -p <password>`);
  await warnIfDown(route);
}

async function warnIfDown(route) {
  const { ok } = (await api('GET', `/api/health?route=${route.id}`))[route.id];
  if (ok) return;
  console.warn(`Warning: the server cannot connect to ${formatHostPort(route.host, route.port)}. Is the app running,`
    + ' is it listening on 0.0.0.0 and not only on localhost, and does the firewall allow the port?');
}

async function update({ values, positionals }) {
  const input = routeInput(values);
  if (values.target) input.target = await resolveOwnTarget(values.target);
  if (values.secure) input.insecureTls = false;
  if (values['no-password']) input.auth = null;
  if (values['no-expires']) input.expiresIn = null;
  if (!Object.keys(input).length) throw new UserError('Give at least one option to change. Help: rproxy help');
  const route = await api('PATCH', routePath(positionals), input);
  console.log(`Updated: ${route.url}  ->  ${route.target}`);
  await warnIfDown(route);
}

const routePath = (positionals) => `/api/routes/${encodeURIComponent(required(positionals, 'An app name'))}`;

async function toggle({ positionals }, enabled) {
  const route = await api('PATCH', routePath(positionals), { enabled });
  console.log(`${enabled ? 'Turned on' : 'Turned off'}: ${route.url}`);
  if (enabled && route.expired) console.warn(`Warning: this app has expired. To extend it: rproxy update ${route.subdomain} --expires 2h`);
}

async function remove({ positionals }) {
  const route = await api('DELETE', routePath(positionals));
  console.log(`Deleted: ${route.url}`);
}

async function list({ values }) {
  const [routes, health] = await Promise.all([api('GET', '/api/routes'), api('GET', '/api/health')]);
  if (values.json) return console.log(JSON.stringify(routes.map((r) => ({ ...r, reachable: health[r.id]?.ok ?? null })), null, 2));
  if (!routes.length) return console.log('Nothing published. Example: rproxy expose 192.168.1.20:3000 --name demo');
  printTable(['ADDRESS', 'TARGET', 'STATUS', 'PASSWORD', 'EXPIRES'], routes.map((r) => [
    r.url,
    formatTarget(r),
    r.expired ? 'expired' : !r.enabled ? 'off' : health[r.id]?.ok ? 'live' : 'target down',
    r.auth ? r.auth.username : '-',
    r.expiresAt ? new Date(r.expiresAt).toLocaleString('en-GB') : '-',
  ]));
}

async function logs({ values, positionals }) {
  const query = positionals[0] ? `?route=${encodeURIComponent(positionals[0])}` : '';
  const entries = (await api('GET', `/api/logs${query}`)).toReversed();
  if (values.json) return console.log(JSON.stringify(entries, null, 2));
  if (!entries.length) return console.log('No requests yet.');
  for (const e of entries) {
    console.log(`${new Date(e.time).toLocaleTimeString('en-GB')}  ${e.status}  ${e.method.padEnd(6)} ${e.host}${e.path}  ${e.ms} ms  ${e.ip}`);
  }
}

async function status({ values }) {
  const [info, dns] = await Promise.all([api('GET', '/api/status'), api('GET', '/api/dns')]);
  if (values.json) return console.log(JSON.stringify({ ...info, dns }, null, 2));
  console.log(`Domain       *.${info.domain}`);
  console.log(`Mode         ${info.mode === 'caddy' ? 'behind Caddy' : 'standalone'}`);
  console.log(`DNS          ${describeDns(dns)}`);
  const cert = info.certificate;
  console.log(`Certificate  ${!cert ? 'managed by Caddy' : cert.expiresAt ? `valid, expires ${new Date(cert.expiresAt).toLocaleDateString('en-GB')}` : cert.state === 'error' ? 'failed' : 'requesting'}`);
  if (cert?.error) console.log(`             ${cert.error}`);
}

function describeDns(dns) {
  if (dns.error === 'missing') return 'no wildcard record';
  if (dns.error) return 'could not check (DNS server unreachable)';
  return dns.ok ? `OK (${dns.addresses.join(', ')})` : `points to a different address: ${dns.addresses.join(', ')} (expected ${dns.expected})`;
}

async function dnsSync({ values, positionals }) {
  if (positionals[0] !== 'sync') throw new UserError('Usage: rproxy dns sync [--force]');
  printDns(await api('POST', '/api/dns/sync', { force: Boolean(values.force) }));
}

function printDns({ action, name, ip }) {
  const verb = { created: 'created', updated: 'updated', unchanged: 'already correct' }[action];
  console.log(`DNS: ${name} -> ${ip}, ${verb}.`);
}

async function certRenew({ positionals }) {
  if (positionals[0] !== 'renew') throw new UserError('Usage: rproxy cert renew');
  console.log('Requesting a certificate, this can take a minute or two...');
  const cert = await api('POST', '/api/cert/renew');
  console.log(`Certificate ready, expires ${new Date(cert.expiresAt).toLocaleDateString('en-GB')}.`);
}

async function passwd() {
  const { url } = client();
  const current = await askSecret('Current password');
  const next = await newPassword('New password');
  await api('POST', '/api/password', { current, next });
  const { token } = await api('POST', '/api/login', { password: next, cli: true, label: os.hostname() }, { url });
  writeJson(clientPath(), { url, token });
  console.log('Password changed. Other sessions were signed out.');
}

function printTable(header, rows) {
  const widths = header.map((h, i) => Math.max(h.length, ...rows.map((r) => r[i].length)));
  for (const row of [header, ...rows]) console.log(row.map((cell, i) => cell.padEnd(widths[i])).join('  ').trimEnd());
}
