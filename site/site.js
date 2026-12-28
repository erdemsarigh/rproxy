'use strict';

const REPO = 'erdemsarigh/rproxy';

// Komut satırı aracının adı veya seçenekleri değişirse yalnızca burası ve
// index.html içindeki #komut örneği güncellenir.
const CLI = { run: 'npx rproxy-app', user: '--user', password: '--password', name: '--name' };

const $ = (id) => document.getElementById(id);

// --- Komut hazırlama ---

const RANDOM_NAME = $('kablo-ad').textContent;
const DEFAULT_NOTE = $('not').textContent;
const quote = (text) => (/^[\w.@:-]+$/.test(text) ? text : `'${text.replaceAll("'", `'\\''`)}'`);

function buildCommand() {
  const port = $('port').value.trim();
  const user = $('kullanici').value.trim();
  const password = $('parola').value;
  const name = $('ad').value.trim().toLowerCase();

  let error = '';
  if (!/^\d+$/.test(port) || port < 1 || port > 65535) error = 'Port 1 ile 65535 arasında bir sayı olmalı.';
  else if (user && !password) error = 'Kullanıcı adı için parola da yazın.';
  else if (password && password.length < 6) error = 'Parola en az 6 karakter olmalı.';
  else if (name && !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(name)) error = 'Ad yalnızca a-z, 0-9 ve tire içerebilir.';

  const parts = [CLI.run, port || '3000'];
  if (user) parts.push(CLI.user, quote(user));
  if (password) parts.push(CLI.password, quote(password));
  if (name) parts.push(CLI.name, quote(name));
  return { command: parts.join(' '), error, port, name };
}

function render() {
  const { command, error, port, name } = buildCommand();
  $('komut').textContent = command;
  $('not').textContent = error || (name ? `Ad seçmek ücretli üyelere özel. Önce: ${CLI.run} login <anahtar>` : DEFAULT_NOTE);
  $('kablo-port').textContent = port || '3000';
  $('kablo-ad').textContent = (!error && name) || RANDOM_NAME;
}

$('komut-formu').addEventListener('input', render);
$('komut-formu').addEventListener('submit', async (event) => {
  event.preventDefault();
  const { command, error } = buildCommand();
  if (error) return;
  try {
    await navigator.clipboard.writeText(command);
    $('not').textContent = 'Kopyalandı. Terminale yapıştırıp çalıştırın.';
  } catch {
    getSelection().selectAllChildren($('komut'));
    $('not').textContent = 'Komut seçildi, kopyalayabilirsiniz.';
  }
});
render();

// --- GitHub star sayısı ---
// Sayı ziyaretçinin tarayıcısından okunur. GitHub, IP başına saatte 60 isteğe izin
// verdiği için sonuç bir saat saklanır. Okunamazsa bağlantı sayısız görünür.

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
    if (!Number.isInteger(count)) throw new Error('stargazers_count yok');
    try {
      localStorage.setItem(CACHE_KEY, JSON.stringify({ at: Date.now(), count }));
    } catch { /* gizli pencerede saklanamayabilir */ }
    return count;
  } catch {
    return cached?.count ?? null;
  }
}

loadStars().then((count) => {
  if (count === null) return;
  const text = new Intl.NumberFormat('tr', { notation: 'compact', maximumFractionDigits: 1 }).format(count);
  for (const el of document.querySelectorAll('[data-stars]')) {
    el.textContent = text;
    el.setAttribute('aria-label', `${count} yıldız`);
    el.hidden = false;
  }
});
