'use strict';

const REPO = 'erdemsarigh/rproxy';

// If the name or options of the command line tool change, only this and the
// #command example in index.html and tr/index.html need updating.
const CLI = { run: 'npx rproxy-app', user: '--user', password: '--password', name: '--name' };

// To add a language: add a section to this table, <lang>/index.html and the language links.
const TEXT = {
  en: {
    port: 'Port must be a number from 1 to 65535.',
    userNeedsPassword: 'Add a password to go with the username.',
    shortPassword: 'Password must be at least 6 characters.',
    name: 'A name can only use a-z, 0-9 and hyphens.',
    paidName: (login) => `Choosing a name is for paid members. First run: ${login}`,
    key: '<key>',
    copied: 'Copied. Paste it into your terminal.',
    selected: 'Command selected, ready to copy.',
    stars: (count) => `${count} stars`,
  },
  tr: {
    port: 'Port 1 ile 65535 arasında bir sayı olmalı.',
    userNeedsPassword: 'Kullanıcı adı için parola da yazın.',
    shortPassword: 'Parola en az 6 karakter olmalı.',
    name: 'Ad yalnızca a-z, 0-9 ve tire içerebilir.',
    paidName: (login) => `Ad seçmek ücretli üyelere özel. Önce: ${login}`,
    key: '<anahtar>',
    copied: 'Kopyalandı. Terminale yapıştırıp çalıştırın.',
    selected: 'Komut seçildi, kopyalayabilirsiniz.',
    stars: (count) => `${count} yıldız`,
  },
};
const LANG = document.documentElement.lang;
const text = TEXT[LANG];

const $ = (id) => document.getElementById(id);

// --- Command builder ---

const EXAMPLE_NAME = $('cable-name').textContent;
const FREE_NAME = $('run-name').textContent;
const OPEN_ACCESS = $('run-access').textContent;
const DEFAULT_NOTE = $('note').textContent;
const quote = (value) => (/^[\w.@:-]+$/.test(value) ? value : `'${value.replaceAll("'", `'\\''`)}'`);

function buildCommand() {
  const port = $('port').value.trim();
  const user = $('user').value.trim();
  const password = $('password').value;
  const name = $('name').value.trim().toLowerCase();

  let error = '';
  if (!/^\d+$/.test(port) || port < 1 || port > 65535) error = text.port;
  else if (user && !password) error = text.userNeedsPassword;
  else if (password && password.length < 6) error = text.shortPassword;
  else if (name && !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(name)) error = text.name;

  const parts = [CLI.run, port || '3000'];
  if (user) parts.push(CLI.user, quote(user));
  if (password) parts.push(CLI.password, quote(password));
  if (name) parts.push(CLI.name, quote(name));
  return { command: parts.join(' '), error, port, user, password, name };
}

function render() {
  const { command, error, port, user, password, name } = buildCommand();
  $('command').textContent = command;
  $('note').textContent = error || (name ? text.paidName(`${CLI.run} login ${text.key}`) : DEFAULT_NOTE);
  $('cable-port').textContent = port || '3000';
  $('cable-name').textContent = (!error && name) || EXAMPLE_NAME;
  if (error) return;

  // The terminal keeps the last valid command. Its lines are a shortened copy of the client output.
  $('run-command').textContent = command;
  $('run-port').textContent = port;
  $('run-name').textContent = $('phone-name').textContent = name || FREE_NAME;
  $('run-access').textContent = password ? `  Visitors need the password. Username: ${user || 'dev'}` : OPEN_ACCESS;
  $('run-plan').hidden = Boolean(name);
}

$('builder').addEventListener('input', render);
$('builder').addEventListener('submit', async (event) => {
  event.preventDefault();
  const { command, error } = buildCommand();
  if (error) return;
  try {
    await navigator.clipboard.writeText(command);
    $('note').textContent = text.copied;
  } catch {
    getSelection().selectAllChildren($('command'));
    $('note').textContent = text.selected;
  }
});
render();

// --- GitHub star count ---
// The count is read from the visitor's browser. GitHub allows 60 requests per hour
// per IP, so the result is kept for an hour. If it cannot be read, the link shows no count.

const CACHE_KEY = 'rproxy-stars';
const HOUR = 3_600_000;

function readCache() {
  try {
    return JSON.parse(localStorage.getItem(CACHE_KEY));
  } catch {
    return null;
  }
}

async function loadStars() {
  const cached = readCache();
  if (cached && Date.now() - cached.at < HOUR) return cached.count;
  try {
    const response = await fetch(`https://api.github.com/repos/${REPO}`);
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const count = (await response.json()).stargazers_count;
    if (!Number.isInteger(count)) throw new Error('stargazers_count missing');
    try {
      localStorage.setItem(CACHE_KEY, JSON.stringify({ at: Date.now(), count }));
    } catch { /* may not be available in a private window */ }
    return count;
  } catch {
    return cached?.count ?? null;
  }
}

loadStars().then((count) => {
  if (count === null) return;
  const label = new Intl.NumberFormat(LANG, { notation: 'compact', maximumFractionDigits: 1 }).format(count);
  for (const el of document.querySelectorAll('[data-stars]')) {
    el.textContent = label;
    el.setAttribute('aria-label', text.stars(count));
    el.hidden = false;
  }
});
