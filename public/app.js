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
    throw new Error('Cannot reach the RProxy server.');
  });
  const data = await response.json().catch(() => ({}));
  if (response.status === 401) throw new Unauthorized();
  if (!response.ok) throw new Error(data.error ?? `The server returned HTTP ${response.status}.`);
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

/** Locks the form while submitting and shows errors inside it. */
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

/** One-click actions outside a form. */
async function attempt(action) {
  try {
    notify();
    await action();
  } catch (err) {
    if (err instanceof Unauthorized) showLogin();
    else notify(err.message);
  }
}

// --- Session ---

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

// --- System status ---

let dnsState = null;

async function checkDns() {
  dnsState = await api('GET', '/api/dns').catch(() => ({ error: 'unreachable' }));
  renderSystem();
}

const day = (iso) => new Date(iso).toLocaleDateString('en-GB', { day: 'numeric', month: 'long', year: 'numeric' });

function certificateText(cert) {
  if (!cert) return ['managed by Caddy', ''];
  if (cert.error && cert.expiresAt) return [`valid until ${day(cert.expiresAt)}, renewal failed`, 'bad'];
  if (cert.expiresAt) return [`valid until ${day(cert.expiresAt)}`, 'good'];
  return cert.state === 'error' ? ['failed', 'bad'] : ['requesting', ''];
}

function dnsText(dns) {
  if (!dns) return ['checking', ''];
  if (dns.error === 'missing') return ['no wildcard record', 'bad'];
  if (dns.error) return ['could not check', ''];
  return dns.ok ? ['OK', 'good'] : [`points to ${dns.addresses.join(', ')}`, 'bad'];
}

function renderSystem() {
  const row = (label, [text, tone], title) => el('div', {}, el('dt', {}, label), el('dd', { className: tone, title: title ?? '' }, text));
  $('#system').replaceChildren(
    row('Certificate', certificateText(info.certificate), info.certificate?.error),
    row('DNS', dnsText(dnsState), info.publicIp && `Expected: ${info.publicIp}`),
  );
}

// --- Published apps ---

onSubmit($('#publish'), async (fields) => {
  const input = { target: fields.target.value, subdomain: fields.subdomain.value, expiresIn: fields.expiresIn.value };
  if (fields.password.value) input.auth = { password: fields.password.value };
  await api('POST', '/api/routes', input);
  $('#publish').reset();
  notify();
  await refresh();
});

const DOWN_REASON = { refused: 'app is not running', timeout: 'target is not responding', unreachable: 'target is unreachable' };

function stateOf(route, health) {
  if (route.expired) return ['', 'expired'];
  if (!route.enabled) return ['', 'off'];
  if (!health) return ['', 'checking'];
  return health.ok ? ['up', 'live'] : ['down', DOWN_REASON[health.reason]];
}

function remaining(iso) {
  const minutes = Math.max(1, Math.round((Date.parse(iso) - Date.now()) / 60_000));
  if (minutes < 60) return `${minutes} min left`;
  return minutes < 48 * 60 ? `${Math.round(minutes / 60)} h left` : `${Math.round(minutes / 1440)} days left`;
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
        (live || route.auth) && el('span', {}, route.auth ? `password (${route.auth.username})` : 'open to anyone'),
        live && route.expiresAt && el('span', {}, remaining(route.expiresAt)),
        route.requests > 0 && el('span', {}, `${route.requests} ${route.requests === 1 ? 'request' : 'requests'}`),
        route.description && el('span', {}, route.description))),
    el('input', {
      type: 'checkbox', className: 'switch', checked: live, role: 'switch', 'data-key': `switch-${route.id}`,
      ariaLabel: `${route.subdomain} is live`,
      onchange: (event) => attempt(async () => {
        const enabled = event.target.checked;
        try {
          // Turning an expired app back on removes its expiry.
          await api('PATCH', `/api/routes/${route.id}`, { enabled, ...(enabled && route.expired && { expiresIn: null }) });
        } finally {
          await refresh(true);
        }
      }),
    }),
    el('div', { className: 'buttons' },
      el('button', { type: 'button', 'data-key': `copy-${route.id}`, onclick: (event) => copy(event.currentTarget, route.url) }, 'Copy'),
      el('button', { type: 'button', 'data-key': `edit-${route.id}`, onclick: () => openEditor(route) }, 'Edit')));
}

async function copy(button, text) {
  // The clipboard API only exists on HTTPS, and the panel is opened over HTTP on the local network.
  const field = el('textarea', { value: text, readOnly: true });
  document.body.append(field);
  field.select();
  const copied = navigator.clipboard ? await navigator.clipboard.writeText(text).then(() => true, () => false) : document.execCommand('copy');
  field.remove();
  button.textContent = copied ? 'Copied' : 'Copy failed';
  setTimeout(() => (button.textContent = 'Copy'), 1500);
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
    el('td', {}, new Date(entry.time).toLocaleTimeString('en-GB')),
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

// --- Editing ---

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
  f.password.placeholder = route.auth ? 'type to change' : '';
  f.expiresIn.value = 'keep';
  f.expiresIn.options[0].textContent = route.expiresAt ? `Keep (${new Date(route.expiresAt).toLocaleString('en-GB')})` : 'Keep (no expiry)';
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
  deleteButton.textContent = 'Delete app';
}

deleteButton.addEventListener('click', async () => {
  if (!deleteButton.dataset.armed) {
    deleteButton.dataset.armed = 'yes';
    deleteButton.textContent = 'Click again to delete';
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
