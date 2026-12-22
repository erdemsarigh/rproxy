const $ = (selector, root = document) => root.querySelector(selector);

let info = null;
let editing = null;
let pollTimer = null;

class Unauthorized extends Error {}

async function api(method, path, body) {
  const response = await fetch(path, {
    method,
    headers: method === 'GET' ? {} : { 'content-type': 'application/json' },
    body: method === 'GET' ? undefined : JSON.stringify(body ?? {}),
  }).catch(() => {
    throw new Error('RProxy sunucusuna ulaşılamıyor.');
  });
  const data = await response.json().catch(() => ({}));
  if (response.status === 401) throw new Unauthorized();
  if (!response.ok) throw new Error(data.error ?? `Sunucu HTTP ${response.status} döndürdü.`);
  return data;
}

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
    else if (key in node) node[key] = value;
    else node.setAttribute(key, value);
  }
  node.append(...children.filter((child) => child !== null && child !== false));
  return node;
}

function showError(form, message) {
  const box = $('.error', form);
  box.textContent = message ?? '';
  box.hidden = !message;
}

function notify(message) {
  $('#notice').textContent = message ?? '';
  $('#notice').hidden = !message;
}

/** Form gönderimini kilitler, hatayı formun içinde gösterir. */
function onSubmit(form, action) {
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    const button = $('button.primary', form);
    button.disabled = true;
    showError(form);
    try {
      await action(form.elements);
    } catch (err) {
      if (err instanceof Unauthorized) showLogin();
      else showError(form, err.message);
    } finally {
      button.disabled = false;
    }
  });
}

/** Form dışındaki tek tıklık işlemler. */
async function attempt(action) {
  try {
    notify();
    await action();
  } catch (err) {
    if (err instanceof Unauthorized) showLogin();
    else notify(err.message);
  }
}

// --- Oturum ---

function showLogin() {
  clearTimeout(pollTimer);
  if ($('#editor').open) $('#editor').close();
  $('#app').hidden = true;
  $('#login').hidden = false;
  $('#login-form input').focus();
}

async function start() {
  info = await api('GET', '/api/status');
  $('#login').hidden = true;
  $('#app').hidden = false;
  $('#domain').textContent = `*.${info.domain}`;
  $('#suffix').textContent = `.${info.domain}`;
  document.title = `${info.domain} · RProxy`;
  renderSystem(null);
  checkDns();
  await poll();
}

onSubmit($('#login-form'), async (fields) => {
  await api('POST', '/api/login', { password: fields.password.value });
  fields.password.value = '';
  await start();
});

$('#logout').addEventListener('click', () => attempt(async () => {
  await api('POST', '/api/logout');
  showLogin();
}));

// --- Sistem durumu ---

let dnsState = null;

async function checkDns() {
  dnsState = await api('GET', '/api/dns').catch(() => ({ error: 'unreachable' }));
  renderSystem();
}

const day = (iso) => new Date(iso).toLocaleDateString('tr-TR', { day: 'numeric', month: 'long', year: 'numeric' });

function certificateText(cert) {
  if (!cert) return ['Caddy yönetiyor', ''];
  if (cert.error && cert.expiresAt) return [`${day(cert.expiresAt)} tarihine kadar, yenilenemedi`, 'bad'];
  if (cert.expiresAt) return [`${day(cert.expiresAt)} tarihine kadar`, 'good'];
  return cert.state === 'error' ? ['alınamadı', 'bad'] : ['alınıyor', ''];
}

function dnsText(dns) {
  if (!dns) return ['denetleniyor', ''];
  if (dns.error === 'missing') return ['wildcard kaydı yok', 'bad'];
  if (dns.error) return ['denetlenemedi', ''];
  return dns.ok ? ['tamam', 'good'] : [`${dns.addresses.join(', ')} adresine gidiyor`, 'bad'];
}

function renderSystem() {
  const row = (label, [text, tone], title) => el('div', {}, el('dt', {}, label), el('dd', { className: tone, title: title ?? '' }, text));
  $('#system').replaceChildren(
    row('Sertifika', certificateText(info.certificate), info.certificate?.error),
    row('DNS', dnsText(dnsState), info.publicIp && `Beklenen: ${info.publicIp}`),
  );
}

// --- Yayınlar ---

onSubmit($('#publish'), async (fields) => {
  const input = { target: fields.target.value, subdomain: fields.subdomain.value, expiresIn: fields.expiresIn.value };
  if (fields.password.value) input.auth = { password: fields.password.value };
  await api('POST', '/api/routes', input);
  $('#publish').reset();
  notify();
  await refresh();
});

const DOWN_REASON = { refused: 'uygulama çalışmıyor', timeout: 'hedef yanıt vermiyor', unreachable: 'hedefe ulaşılamıyor' };

function stateOf(route, health) {
  if (route.expired) return ['', 'süresi doldu'];
  if (!route.enabled) return ['', 'kapalı'];
  if (!health) return ['', 'denetleniyor'];
  return health.ok ? ['up', 'yayında'] : ['down', DOWN_REASON[health.reason]];
}

function remaining(iso) {
  const minutes = Math.max(1, Math.round((Date.parse(iso) - Date.now()) / 60_000));
  if (minutes < 60) return `${minutes} dakika kaldı`;
  return minutes < 48 * 60 ? `${Math.round(minutes / 60)} saat kaldı` : `${Math.round(minutes / 1440)} gün kaldı`;
}

function routeRow(route, health) {
  const [tone, label] = stateOf(route, health);
  const live = route.enabled && !route.expired;
  return el('li', { className: live ? '' : 'inactive' },
    el('span', { className: `dot ${tone}`, title: label }),
    el('div', {},
      live
        ? el('a', { className: 'address', href: route.url, target: '_blank', rel: 'noreferrer', 'data-key': `open-${route.id}` }, route.url.slice(8))
        : el('span', { className: 'address' }, route.url.slice(8)),
      el('div', { className: 'meta' },
        el('code', {}, route.target),
        el('span', { className: tone === 'down' ? 'down' : '' }, label),
        (live || route.auth) && el('span', {}, route.auth ? `parolalı (${route.auth.username})` : 'herkese açık'),
        live && route.expiresAt && el('span', {}, remaining(route.expiresAt)),
        route.requests > 0 && el('span', {}, `${route.requests} istek`),
        route.description && el('span', {}, route.description))),
    el('input', {
      type: 'checkbox', className: 'switch', checked: live, role: 'switch', 'data-key': `switch-${route.id}`,
      ariaLabel: `${route.subdomain} yayında`,
      onchange: (event) => attempt(async () => {
        const enabled = event.target.checked;
        try {
          // Süresi dolmuş yayını açmak, onu süresiz yapar.
          await api('PATCH', `/api/routes/${route.id}`, { enabled, ...(enabled && route.expired && { expiresIn: null }) });
        } finally {
          await refresh(true);
        }
      }),
    }),
    el('div', { className: 'buttons' },
      el('button', { type: 'button', 'data-key': `copy-${route.id}`, onclick: (event) => copy(event.currentTarget, route.url) }, 'Kopyala'),
      el('button', { type: 'button', 'data-key': `edit-${route.id}`, onclick: () => openEditor(route) }, 'Düzenle')));
}

async function copy(button, text) {
  // Pano API'si yalnızca HTTPS'te var; arayüz yerel ağda HTTP ile açılıyor.
  const field = el('textarea', { value: text, readOnly: true });
  document.body.append(field);
  field.select();
  const copied = navigator.clipboard ? await navigator.clipboard.writeText(text).then(() => true, () => false) : document.execCommand('copy');
  field.remove();
  button.textContent = copied ? 'Kopyalandı' : 'Kopyalanamadı';
  setTimeout(() => (button.textContent = 'Kopyala'), 1500);
}

let lastRender = '';

async function refresh(force = false) {
  const [routes, health, logs, status] = await Promise.all([
    api('GET', '/api/routes'), api('GET', '/api/health'), api('GET', '/api/logs'), api('GET', '/api/status'),
  ]);
  info = status;
  renderSystem();
  const minute = Math.floor(Date.now() / 60_000);
  const signature = JSON.stringify([routes, health, minute]);
  if (force || signature !== lastRender) {
    lastRender = signature;
    const focused = document.activeElement?.dataset.key;
    routes.sort((a, b) => a.subdomain.localeCompare(b.subdomain));
    $('#routes').replaceChildren(...routes.map((route) => routeRow(route, health[route.id])));
    if (focused) $(`[data-key="${focused}"]`)?.focus();
  }
  $('#routes').hidden = !routes.length;
  $('#empty').hidden = routes.length > 0;
  renderLogs(logs);
}

function renderLogs(logs) {
  $('#logs').hidden = !logs.length;
  $('#no-logs').hidden = logs.length > 0;
  $('#logs tbody').replaceChildren(...logs.slice(0, 50).map((entry) => el('tr', {},
    el('td', {}, new Date(entry.time).toLocaleTimeString('tr-TR')),
    el('td', { className: entry.status >= 500 ? 'fail' : '' }, String(entry.status)),
    el('td', { className: 'request', title: `${entry.host}${entry.path}` }, `${entry.method} ${entry.host}${entry.path}`),
    el('td', { className: 'num' }, `${entry.ms} ms`),
    el('td', {}, entry.ip))));
}

async function poll() {
  clearTimeout(pollTimer);
  if (!document.hidden) {
    try {
      await refresh();
    } catch (err) {
      if (err instanceof Unauthorized) return showLogin();
      notify(err.message);
    }
  }
  pollTimer = setTimeout(poll, 5_000);
}

// --- Düzenleme ---

const editor = $('#editor');
const editForm = $('#edit-form');

function openEditor(route) {
  editing = route;
  const f = editForm.elements;
  f.target.value = route.target;
  f.subdomain.value = route.subdomain;
  f.description.value = route.description;
  f.protected.checked = Boolean(route.auth);
  f.username.value = route.auth?.username ?? 'dev';
  f.password.value = '';
  f.password.placeholder = route.auth ? 'değiştirmek için yazın' : '';
  f.expiresIn.value = 'keep';
  f.expiresIn.options[0].textContent = route.expiresAt ? `Değiştirme (${new Date(route.expiresAt).toLocaleString('tr-TR')})` : 'Değiştirme (süresiz)';
  f.rewriteHost.checked = route.hostHeader === 'target';
  f.insecureTls.checked = route.insecureTls;
  resetDelete();
  showError(editForm);
  syncAuthFields();
  editor.showModal();
}

function syncAuthFields() {
  $('#auth-fields').hidden = !editForm.elements.protected.checked;
}
editForm.elements.protected.addEventListener('change', syncAuthFields);
$('#cancel').addEventListener('click', () => editor.close());

onSubmit(editForm, async (f) => {
  const input = {
    target: f.target.value,
    subdomain: f.subdomain.value,
    description: f.description.value,
    hostHeader: f.rewriteHost.checked ? 'target' : 'preserve',
    insecureTls: f.insecureTls.checked,
    auth: f.protected.checked ? { username: f.username.value, password: f.password.value } : null,
  };
  if (f.expiresIn.value !== 'keep') input.expiresIn = f.expiresIn.value;
  await api('PATCH', `/api/routes/${editing.id}`, input);
  editor.close();
  await refresh(true);
});

const deleteButton = $('#delete');

function resetDelete() {
  delete deleteButton.dataset.armed;
  deleteButton.textContent = 'Yayını sil';
}

deleteButton.addEventListener('click', async () => {
  if (!deleteButton.dataset.armed) {
    deleteButton.dataset.armed = 'yes';
    deleteButton.textContent = 'Silmek için tekrar basın';
    return;
  }
  try {
    await api('DELETE', `/api/routes/${editing.id}`);
    editor.close();
    await refresh(true);
  } catch (err) {
    showError(editForm, err.message);
  }
});

start().catch((err) => {
  showLogin();
  if (!(err instanceof Unauthorized)) showError($('#login-form'), err.message);
});
