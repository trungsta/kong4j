'use strict';
// kong4j manager: a dependency-free single page app. Forms are generated
// from the gateway's own /schemas endpoints, so every entity and every
// plugin can be edited without the UI knowing its fields in advance.

const API = '/api';
const $app = document.getElementById('app');

// ---------- small helpers ----------
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'value') el.value = v;
    else if (k === 'checked' || k === 'selected' || k === 'disabled') el[k] = !!v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid == null || kid === false) continue;
    el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
function toast(msg, bad) {
  const t = h('div', { class: 'toast' + (bad ? ' bad' : '') }, msg);
  document.getElementById('toasts').append(t);
  setTimeout(() => t.remove(), bad ? 6000 : 3000);
}
class ApiError extends Error {
  constructor(status, body) { super((body && body.message) || 'Request failed (' + status + ')'); this.status = status; this.body = body || {}; }
}
async function api(method, path, body) {
  const opt = { method, headers: {}, credentials: 'same-origin' };
  if (body !== undefined) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
  const res = await fetch(path.startsWith('/auth/') ? path : API + path, opt);
  if (res.status === 204) return null;
  let data = null;
  try { data = await res.json(); } catch (e) { /* no body */ }
  if (res.status === 401 && !path.startsWith('/auth/')) { showLogin(); throw new ApiError(401, { message: 'Please sign in again' }); }
  if (!res.ok) throw new ApiError(res.status, data);
  return data;
}
const short = id => (id || '').slice(0, 8);
const enc = encodeURIComponent;

// ---------- what the UI knows about entities ----------
const ENT = {
  services: { title: 'Gateway services', one: 'service', schema: 'services', cols: ['name', 'protocol', 'host', 'port', 'path', 'enabled'],
    about: 'A service is an upstream API the gateway forwards requests to.', kids: ['routes', 'plugins'], fk: 'service' },
  routes: { title: 'Routes', one: 'route', schema: 'routes', cols: ['name', 'protocols', 'methods', 'hosts', 'paths', 'service'],
    about: 'Routes decide which requests reach which service.', kids: ['plugins'], fk: 'route' },
  consumers: { title: 'Consumers', one: 'consumer', schema: 'consumers', cols: ['username', 'custom_id', 'tags'],
    about: 'Consumers are the people and applications that call your APIs.', kids: ['key-auth', 'basic-auth', 'jwt', 'acls', 'plugins'], fk: 'consumer' },
  plugins: { title: 'Plugins', one: 'plugin', schema: 'plugins', cols: ['name', 'instance_name', 'service', 'route', 'consumer', 'enabled'],
    about: 'Plugins add authentication, traffic control, transformations and logging.' },
  upstreams: { title: 'Upstreams', one: 'upstream', schema: 'upstreams', cols: ['name', 'algorithm', 'hash_on', 'tags'],
    about: 'An upstream load-balances a service over several targets, with health checks.', kids: ['targets'], fk: 'upstream' },
  certificates: { title: 'Certificates', one: 'certificate', schema: 'certificates', cols: ['id', 'snis', 'tags'],
    about: 'TLS certificates served by the proxy, chosen by SNI.', kids: ['snis'], fk: 'certificate' },
  snis: { title: 'SNIs', one: 'SNI', schema: 'snis', cols: ['name', 'certificate'], about: 'Hostnames mapped to certificates.' },
  ca_certificates: { title: 'CA certificates', one: 'CA certificate', schema: 'ca_certificates', cols: ['id', 'cert_digest', 'tags'], about: 'Trusted certificate authorities.' },
  vaults: { title: 'Vaults', one: 'vault', schema: 'vaults', cols: ['prefix', 'name', 'description'], about: 'Vault references for secrets.' },
  'key-sets': { title: 'Key sets', one: 'key set', schema: 'key_sets', cols: ['name', 'tags'], about: 'Groups of keys.', kids: ['keys'], fk: 'set' },
  keys: { title: 'Keys', one: 'key', schema: 'keys', cols: ['name', 'kid', 'set'], about: 'JWK or PEM keys.' },
  'rbac/users': { title: 'Admin tokens', one: 'admin token', schema: 'rbac_users', cols: ['name', 'roles', 'enabled', 'comment'],
    about: 'Tokens for the Admin API, sent in the Kong-Admin-Token header. A token is shown once, when it is created.' },
  // only reachable under a parent
  targets: { title: 'Targets', one: 'target', schema: 'targets', cols: ['target', 'weight', 'tags'], nested: true },
  'key-auth': { title: 'API keys', one: 'API key', schema: 'keyauth_credentials', cols: ['key', 'tags'], nested: true },
  'basic-auth': { title: 'Basic auth credentials', one: 'credential', schema: 'basicauth_credentials', cols: ['username', 'tags'], nested: true },
  jwt: { title: 'JWT credentials', one: 'JWT credential', schema: 'jwt_secrets', cols: ['key', 'algorithm', 'tags'], nested: true },
  acls: { title: 'ACL groups', one: 'group', schema: 'acls', cols: ['group', 'tags'], nested: true },
};
const REF = { services: 'services', routes: 'routes', consumers: 'consumers', upstreams: 'upstreams', certificates: 'certificates', key_sets: 'key-sets' };
const NAV = [['', 'Overview'], null, ['services', 'Gateway services'], ['routes', 'Routes'], ['consumers', 'Consumers'], ['plugins', 'Plugins'], ['upstreams', 'Upstreams'],
  'Security', ['certificates', 'Certificates'], ['ca_certificates', 'CA certificates'], ['snis', 'SNIs'], ['vaults', 'Vaults'], ['key-sets', 'Key sets'], ['keys', 'Keys'],
  'Gateway', ['rbac/users', 'Admin tokens'], ['config', 'Import and export']];

const schemas = {};
async function schemaOf(name) {
  if (!schemas[name]) schemas[name] = (await api('GET', '/schemas/' + name)).fields.map(f => { const [n] = Object.keys(f); return { name: n, ...f[n] }; });
  return schemas[name];
}
const labelOf = e => e.name || e.username || e.custom_id || e.prefix || e.target || e.key || e.group || short(e.id);

// ---------- rendering values ----------
function cell(v, col) {
  if (v == null || (Array.isArray(v) && !v.length)) return h('span', { class: 'nil' }, '–');
  if (typeof v === 'boolean') return h('span', { class: 'tag ' + (v ? 'ok' : 'off') }, col === 'enabled' ? (v ? 'enabled' : 'disabled') : String(v));
  if (Array.isArray(v)) return v.map(x => h('span', { class: 'tag' }, typeof x === 'object' ? JSON.stringify(x) : x));
  if (typeof v === 'object') {
    if (v.id && Object.keys(v).length === 1 && REF[col === 'set' ? 'key_sets' : col + 's']) {
      const path = REF[col === 'set' ? 'key_sets' : col + 's'];
      return h('a', { href: '#/' + path + '/' + v.id, class: 'mono', onclick: e => e.stopPropagation() }, short(v.id));
    }
    return h('code', {}, JSON.stringify(v));
  }
  if (col === 'id' || col === 'cert_digest') return h('span', { class: 'mono' }, col === 'id' ? v : short(v) + '…');
  if (col === 'key' && String(v).length > 12) return h('span', { class: 'mono' }, String(v).slice(0, 6) + '…');
  return String(v);
}
function full(v) {
  if (v == null) return h('span', { class: 'nil' }, '–');
  if (typeof v === 'object' && !Array.isArray(v)) {
    const text = JSON.stringify(v, null, 2);
    return text.split('\n').length > 8 ? h('details', {}, h('summary', {}, Object.keys(v).join(', ')), h('pre', {}, text)) : h('pre', {}, text);
  }
  if (typeof v === 'string' && v.includes('\n')) return h('pre', {}, v);
  return cell(v);
}

// ---------- shell ----------
let me = null, authInfo = null;
function shell(active, ...content) {
  const side = h('nav', { class: 'side' }, h('div', { class: 'brand' }, 'kong4j', h('small', {}, 'gateway manager')),
    NAV.map(item => item === null ? null : typeof item === 'string' ? h('div', { class: 'group' }, item)
      : h('a', { href: '#/' + item[0], class: active === item[0] ? 'on' : '' }, item[1])),
    me && me.via !== 'off' ? h('div', { class: 'who' }, 'Signed in as ', h('b', {}, me.user), h('br'), (me.roles || []).join(', '), h('br'),
      h('button', { class: 'small', onclick: async () => { await api('POST', '/auth/logout'); me = null; showLogin(); } }, 'Sign out')) : null);
  $app.replaceChildren(h('div', { class: 'shell' }, side, h('main', {}, content)));
}
const header = (title, about, ...actions) => h('div', { class: 'head' }, h('div', { class: 'grow' }, h('h1', {}, title), about ? h('p', {}, about) : null), actions);
const crumbs = (...parts) => h('div', { class: 'crumbs' }, parts.filter(Boolean).map((p, i) => [i ? ' / ' : '', Array.isArray(p) ? h('a', { href: p[0] }, p[1]) : p]));

// ---------- sign-in ----------
async function showLogin() {
  authInfo = authInfo || await api('GET', '/auth/config');
  const err = h('div', {});
  const submit = async body => {
    try { me = await api('POST', '/auth/login', body); route(); } catch (e) { err.replaceChildren(h('div', { class: 'alert' }, e.message)); }
  };
  const box = h('div', { class: 'signin' }, h('h1', {}, 'Sign in to kong4j'), h('p', {}, 'Manage services, routes, consumers and plugins.'), err);
  if (authInfo.mode === 'openid-connect' || authInfo.mode === 'saml') {
    box.append(h('a', { class: 'btn primary', href: authInfo.mode === 'saml' ? '/auth/saml/login' : '/auth/oidc/login' }, 'Sign in with single sign-on'));
  }
  if (authInfo.mode === 'basic-auth') {
    const u = h('input', { name: 'username', autocomplete: 'username', value: 'kong_admin' }), p = h('input', { type: 'password', name: 'password', autocomplete: 'current-password' });
    box.append(h('form', { onsubmit: e => { e.preventDefault(); submit({ username: u.value, password: p.value }); } },
      h('div', { class: 'field' }, h('label', {}, 'Username'), u), h('div', { class: 'field' }, h('label', {}, 'Password'), p), h('button', { class: 'primary' }, 'Sign in')));
  }
  if (authInfo.token) {
    const t = h('input', { type: 'password', autocomplete: 'off', placeholder: 'Kong-Admin-Token' });
    box.append(authInfo.mode ? h('div', { class: 'or' }, 'or use an admin token') : null,
      h('form', { onsubmit: e => { e.preventDefault(); submit({ token: t.value }); } }, h('div', { class: 'field' }, h('label', {}, 'Admin token'), t),
        h('button', { class: authInfo.mode ? '' : 'primary' }, 'Sign in with token')));
  }
  $app.replaceChildren(box);
}

// ---------- overview ----------
async function overview() {
  const count = async p => { const r = await api('GET', '/' + p + '?size=1000'); return r.data.length + (r.next ? '+' : ''); };
  const [info, status, s, r, p, c, u] = await Promise.all([api('GET', '/'), api('GET', '/status'), count('services'), count('routes'), count('plugins'), count('consumers'), count('upstreams')]);
  const step = (href, n, l, d) => h('a', { href }, h('div', { class: 'n' }, n), h('div', { class: 'l' }, l), h('div', { class: 'd' }, d));
  const cfg = info.configuration || {};
  shell('', header('Overview', 'How a request travels through this gateway, and what is configured at each step.'),
    h('div', { class: 'flow' },
      step('#/consumers', c, 'Consumers', 'send requests'),
      step('#/routes', r, 'Routes', 'match host, path, method'),
      step('#/plugins', p, 'Plugins', 'authenticate, limit, transform'),
      step('#/services', s, 'Gateway services', 'receive the request'),
      step('#/upstreams', u, 'Upstreams', 'balance across targets')),
    h('div', { class: 'cols' },
      h('div', { class: 'panel pad' }, h('h2', {}, 'This node'), h('dl', { class: 'props' },
        h('dt', {}, 'Version'), h('dd', {}, 'kong4j ' + info.kong4j_version + ', Admin API of Kong ' + info.version),
        h('dt', {}, 'Hostname'), h('dd', {}, info.hostname || '–'),
        h('dt', {}, 'Datastore'), h('dd', {}, (cfg.kong4j_database || cfg.database) + (status.database.reachable ? '' : ' (unreachable)')),
        h('dt', {}, 'Proxy listens on'), h('dd', {}, cfg.proxy_listen),
        h('dt', {}, 'Admin sign-in'), h('dd', {}, cfg.admin_gui_auth || (me && me.via === 'token' ? 'admin token' : 'off')))),
      h('div', { class: 'panel pad' }, h('h2', {}, 'Traffic since start'), h('dl', { class: 'props' },
        h('dt', {}, 'Requests proxied'), h('dd', {}, status.server.total_requests.toLocaleString()),
        h('dt', {}, 'Open connections'), h('dd', {}, status.server.connections_active.toLocaleString()),
        h('dt', {}, 'Connections accepted'), h('dd', {}, status.server.connections_accepted.toLocaleString()),
        h('dt', {}, 'Memory in use'), h('dd', {}, status.memory.workers_lua_vms[0].http_allocated_gc),
        h('dt', {}, 'Plugins available'), h('dd', {}, Object.keys(info.plugins.available_on_server).length)))));
}

// ---------- lists ----------
function table(kind, rows, opt = {}) {
  const ent = ENT[kind];
  if (!rows.length) return h('div', { class: 'empty' }, h('b', {}, 'No ' + ent.title.toLowerCase() + ' yet'), opt.empty || ('Create the first ' + ent.one + ' to get started.'));
  const base = opt.base || kind;
  const cols = ent.cols.filter(c => c !== opt.hide);
  return h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, cols.map(c => h('th', {}, c.replace(/_/g, ' '))), opt.extraHead, h('th', {}))),
    h('tbody', {}, rows.map(e => h('tr', { class: 'link', onclick: () => { location.hash = '#/' + base + '/' + e.id; } },
      cols.map((c, i) => h('td', {}, i === 0 ? h('a', { href: '#/' + base + '/' + e.id }, cell(e[c], c)) : cell(e[c], c))),
      opt.extra ? opt.extra(e) : null,
      h('td', { class: 'act' }, h('button', { class: 'small danger', onclick: ev => { ev.stopPropagation(); remove(base, e, ent); } }, 'Delete')))))));
}
async function remove(base, e, ent, then) {
  if (!confirm('Delete ' + ent.one + ' "' + labelOf(e) + '"? This cannot be undone.')) return;
  try { await api('DELETE', '/' + base + '/' + e.id); toast('Deleted ' + ent.one); then ? then() : route(); } catch (err) { toast(err.message, true); }
}
async function list(kind, query) {
  const ent = ENT[kind];
  const offset = query.get('offset');
  const res = await api('GET', '/' + kind + '?size=50' + (offset ? '&offset=' + enc(offset) : ''));
  const body = h('div', {}, table(kind, res.data));
  const search = h('input', { class: 'search', type: 'search', placeholder: 'Filter this page', 'aria-label': 'Filter this page', oninput: () => {
    const q = search.value.toLowerCase();
    body.replaceChildren(table(kind, res.data.filter(e => JSON.stringify(e).toLowerCase().includes(q))));
  } });
  shell(kind, header(ent.title, ent.about, search, h('a', { class: 'btn primary', href: '#/' + kind + '/new' }, 'New ' + ent.one)),
    h('div', { class: 'panel' }, body, (offset || res.next) ? h('div', { class: 'pager' },
      offset ? h('a', { class: 'btn', href: '#/' + kind }, 'First page') : null,
      res.offset ? h('a', { class: 'btn', href: '#/' + kind + '?offset=' + enc(res.offset) }, 'Next page') : null) : null));
}

// ---------- detail ----------
async function detail(kind, id, parent) {
  const ent = ENT[kind];
  const base = parent ? parent.base + '/' + kind : kind;
  const e = await api('GET', '/' + base + '/' + id);
  const panels = [];
  for (const kid of ent.kids || []) {
    const kent = ENT[kid];
    const kbase = kind + '/' + e.id + '/' + kid;
    if (kid === 'targets') { panels.push(await targetsPanel(e)); continue; }
    const res = await api('GET', '/' + kbase + '?size=200');
    panels.push(h('div', { class: 'panel' }, h('div', { class: 'bar' }, h('h2', {}, kent.title),
      h('a', { class: 'btn', href: kent.nested ? '#/' + kbase + '/new' : '#/' + kid + '/new?' + ent.fk + '=' + e.id }, 'Add ' + kent.one)),
      table(kid, res.data, { base: kent.nested ? kbase : kid, hide: ent.fk, empty: 'Nothing attached to this ' + ent.one + '.' })));
  }
  const back = parent ? '#/' + parent.kind + '/' + parent.id : '#/' + kind;
  shell(parent ? parent.kind : kind,
    crumbs(parent ? ['#/' + parent.kind, ENT[parent.kind].title] : ['#/' + kind, ent.title], parent ? ['#/' + parent.kind + '/' + parent.id, short(parent.id)] : null, parent ? ent.title : null),
    header(labelOf(e), null, h('a', { class: 'btn primary', href: '#/' + base + '/' + e.id + '/edit' }, 'Edit'),
      h('button', { class: 'danger', onclick: () => remove(base, e, ent, () => { location.hash = back; }) }, 'Delete')),
    h('div', { class: 'panel pad' }, h('dl', { class: 'props' }, Object.keys(e).sort((a, b) => (a === 'id' ? -1 : b === 'id' ? 1 : a.localeCompare(b))).map(k =>
      [h('dt', {}, k.replace(/_/g, ' ')), h('dd', {}, k === 'created_at' || k === 'updated_at' ? new Date(e[k] * 1000).toLocaleString() : (typeof e[k] === 'object' && e[k] && e[k].id ? cell(e[k], k) : full(e[k])))]))),
    panels);
}
async function targetsPanel(up) {
  const res = await api('GET', '/upstreams/' + up.id + '/health');
  const mark = async (t, state) => { try { await api('PUT', '/upstreams/' + up.id + '/targets/' + t.id + '/' + state); route(); } catch (e) { toast(e.message, true); } };
  const cls = { HEALTHY: 'ok', UNHEALTHY: 'bad', HEALTHCHECKS_OFF: '' };
  return h('div', { class: 'panel' }, h('div', { class: 'bar' }, h('h2', {}, 'Targets'), h('a', { class: 'btn', href: '#/upstreams/' + up.id + '/targets/new' }, 'Add target')),
    table('targets', res.data, { base: 'upstreams/' + up.id + '/targets', empty: 'Add a target (host:port) so this upstream can receive traffic.',
      extraHead: [h('th', {}, 'health'), h('th', {})],
      extra: t => [h('td', {}, h('span', { class: 'tag ' + (cls[t.health] || '') }, t.health.toLowerCase().replace(/_/g, ' '))),
        h('td', { class: 'act' }, h('button', { class: 'small', onclick: ev => { ev.stopPropagation(); mark(t, t.health === 'UNHEALTHY' ? 'healthy' : 'unhealthy'); } }, t.health === 'UNHEALTHY' ? 'Mark healthy' : 'Mark unhealthy'))] }));
}

// ---------- schema-driven forms ----------
const LONG = /^(cert|key|cert_alt|key_alt|jwk|rsa_public_key|idp_certificate|request_signing_key|request_signing_certificate|private_key|public_key|body)$/;
const SECRET = /(password|secret|user_token)$/;
function control(f, value, editing, fixed) {
  // returns {el, get(): value | undefined (leave out) | throws}
  const empty = () => (editing ? null : undefined);
  const wrap = (input, get, opts = {}) => {
    const el = h('div', { class: 'field', 'data-field': f.name },
      opts.inline ? input : [h('label', {}, f.name.replace(/_/g, ' '), f.required && f.default === undefined ? h('span', { class: 'req' }, ' *') : null), input],
      f.description ? h('div', { class: 'hint' }, f.description) : null,
      opts.hint ? h('div', { class: 'hint' }, opts.hint) : null);
    return { el, get, name: f.name };
  };
  const t = f.type;
  if (t === 'foreign') {
    const path = REF[f.reference];
    const sel = h('select', { disabled: !!fixed }, h('option', { value: '' }, fixed ? short(fixed) : 'None'));
    const current = fixed || (value && value.id) || '';
    if (current) sel.append(h('option', { value: current, selected: true }, short(current)));
    if (!fixed && path) api('GET', '/' + path + '?size=1000').then(r => {
      sel.replaceChildren(h('option', { value: '' }, 'None'), r.data.map(e => h('option', { value: e.id, selected: e.id === current }, labelOf(e) + '  (' + short(e.id) + ')')));
    }).catch(() => {});
    return wrap(sel, () => { const v = fixed || sel.value; return v ? { id: v } : empty(); });
  }
  if (t === 'record') {
    const kids = (f.fields || []).map(sf => { const [n] = Object.keys(sf); return control({ name: n, ...sf[n] }, value ? value[n] : undefined, editing); });
    const el = h('fieldset', { 'data-field': f.name }, h('legend', {}, f.name.replace(/_/g, ' ')), kids.map(k => k.el));
    return { el, name: f.name, kids, get: () => { const o = {}; let any = false; for (const k of kids) { const v = k.get(); if (v !== undefined) { o[k.name] = v; any = true; } } return any || f.required ? o : empty(); } };
  }
  if (t === 'boolean') {
    if (f.default !== undefined || f.required) {
      const cb = h('input', { type: 'checkbox', checked: value != null ? value : f.default });
      return wrap(h('label', { class: 'check' }, cb, f.name.replace(/_/g, ' ')), () => cb.checked, { inline: true });
    }
    const sel = h('select', {}, [['', 'Not set'], ['true', 'Yes'], ['false', 'No']].map(([v, l]) => h('option', { value: v, selected: String(value) === v }, l)));
    return wrap(sel, () => (sel.value === '' ? empty() : sel.value === 'true'));
  }
  if (t === 'string' && f.one_of) {
    const cur = value != null ? value : f.default;
    const sel = h('select', {}, f.required || f.default !== undefined ? null : h('option', { value: '' }, 'Not set'), f.one_of.map(o => h('option', { value: o, selected: o === cur }, o)));
    return wrap(sel, () => (sel.value === '' ? empty() : sel.value));
  }
  if (t === 'number' || t === 'integer') {
    const inp = h('input', { type: 'number', step: t === 'integer' ? '1' : 'any', value: value != null ? value : '', placeholder: f.default !== undefined ? 'default ' + f.default : '' });
    return wrap(inp, () => (inp.value === '' ? empty() : Number(inp.value)));
  }
  if ((t === 'array' || t === 'set') && f.elements && f.elements.type === 'string' && f.elements.one_of && f.elements.one_of.length <= 12) {
    const cur = new Set(value != null ? value : f.default || []);
    const boxes = f.elements.one_of.map(o => [o, h('input', { type: 'checkbox', checked: cur.has(o) })]);
    return wrap(h('div', { class: 'checks' }, boxes.map(([o, cb]) => h('label', {}, cb, o))), () => { const v = boxes.filter(b => b[1].checked).map(b => b[0]); return v.length ? v : empty(); });
  }
  if ((t === 'array' || t === 'set') && f.elements && ['string', 'integer', 'number'].includes(f.elements.type)) {
    const num = f.elements.type !== 'string';
    const ta = h('textarea', { rows: 2, placeholder: f.default && f.default.length ? 'default: ' + f.default.join(', ') : '' }, (value || []).join('\n'));
    return wrap(ta, () => { const v = ta.value.split('\n').map(s => s.trim()).filter(Boolean).map(s => (num ? Number(s) : s)); return v.length ? v : empty(); }, { hint: 'One per line' });
  }
  if (t === 'string') {
    if (LONG.test(f.name)) { const ta = h('textarea', { rows: 5, spellcheck: 'false' }, value || ''); return wrap(ta, () => (ta.value.trim() === '' ? empty() : ta.value)); }
    const inp = h('input', { type: SECRET.test(f.name) ? 'password' : 'text', autocomplete: SECRET.test(f.name) ? 'new-password' : 'off', value: value != null ? value : '',
      placeholder: f.default !== undefined ? 'default ' + f.default : '' });
    return wrap(inp, () => (inp.value === '' ? empty() : inp.value));
  }
  // maps, arrays of records, free-form JSON
  const ta = h('textarea', { rows: 4, spellcheck: 'false' }, value != null ? JSON.stringify(value, null, 2) : '');
  return wrap(ta, () => { if (ta.value.trim() === '') return empty(); try { return JSON.parse(ta.value); } catch (e) { throw new Error(f.name + ': not valid JSON'); } }, { hint: 'JSON' });
}
function showErrors(form, banner, err) {
  form.querySelectorAll('.err').forEach(n => n.remove());
  form.querySelectorAll('.bad').forEach(n => n.classList.remove('bad'));
  banner.replaceChildren(h('div', { class: 'alert' }, err.message));
  const walk = (scope, fields) => {
    for (const [k, v] of Object.entries(fields || {})) {
      const el = [...scope.querySelectorAll('[data-field]')].find(n => n.getAttribute('data-field') === k && n.parentElement.closest('[data-field]') === (scope.matches && scope.matches('[data-field]') ? scope : null));
      if (!el) continue;
      if (v && typeof v === 'object' && !Array.isArray(v)) { walk(el, v); continue; }
      el.classList.add('bad');
      el.append(h('div', { class: 'err' }, Array.isArray(v) ? v.filter(Boolean).join('; ') : String(v)));
      const d = el.closest('details'); if (d) d.open = true;
    }
  };
  walk(form, err.body && err.body.fields);
  banner.scrollIntoView({ block: 'nearest' });
}
const COMMON = { services: ['name', 'protocol', 'host', 'port', 'path', 'enabled', 'tags'], routes: ['name', 'service', 'protocols', 'methods', 'hosts', 'paths', 'strip_path', 'preserve_host', 'tags'],
  upstreams: ['name', 'algorithm', 'hash_on', 'hash_on_header', 'tags'] };

async function form(kind, id, query, parent) {
  const ent = ENT[kind];
  const base = parent ? parent.base + '/' + kind : kind;
  const editing = !!id;
  const existing = editing ? await api('GET', '/' + base + '/' + id) : null;
  let fields = (await schemaOf(ent.schema)).filter(f => !f.auto && f.name !== 'cert_digest' && f.name !== 'user_token_ident');
  if (kind === 'rbac/users' && editing) fields = fields.filter(f => f.name !== 'user_token');
  if (kind === 'rbac/users') fields.forEach(f => { if (f.name === 'user_token') { f.required = false; f.description = 'Leave empty to generate one.'; } });
  if (kind === 'certificates') fields = fields.concat([{ name: 'snis', type: 'array', elements: { type: 'string' }, description: 'Hostnames this certificate is served for.' }]);
  const fixed = {};
  if (parent) fixed[ENT[parent.kind].fk] = parent.id;
  for (const k of ['service', 'route', 'consumer', 'upstream', 'certificate', 'set']) if (query.get(k)) fixed[k] = query.get(k);

  let pluginName = existing ? existing.name : query.get('name');
  if (kind === 'plugins' && !pluginName) return pluginPicker(query);
  let configCtl = null;
  if (kind === 'plugins') {
    const ps = (await api('GET', '/schemas/plugins/' + pluginName)).fields;
    const cfg = ps.map(f => f.config).find(Boolean);
    configCtl = control({ name: 'config', type: 'record', required: true, fields: cfg.fields }, existing ? existing.config : undefined, editing);
    fields = fields.filter(f => f.name !== 'config' && f.name !== 'name');
    if (ps.some(f => f.consumer)) fields = fields.filter(f => f.name !== 'consumer');
  }
  const ctl = fields.map(f => control(f, existing ? existing[f.name] : undefined, editing, fixed[f.name]));
  const common = COMMON[kind];
  const main = common ? ctl.filter(c => common.includes(c.name)) : ctl;
  const rest = common ? ctl.filter(c => !common.includes(c.name)) : [];
  const banner = h('div', {});
  const back = parent ? '#/' + parent.kind + '/' + parent.id : (editing ? '#/' + kind + '/' + id : (Object.keys(fixed).length ? '#/' + REF[Object.keys(fixed)[0] === 'set' ? 'key_sets' : Object.keys(fixed)[0] + 's'] + '/' + Object.values(fixed)[0] : '#/' + kind));
  const f = h('form', { class: 'entity', novalidate: true, onsubmit: async ev => {
    ev.preventDefault();
    try {
      const body = {};
      for (const c of ctl) { const v = c.get(); if (v !== undefined) body[c.name] = v; }
      if (kind === 'plugins') { body.name = pluginName; body.config = configCtl.get() || {}; }
      const saved = editing ? await api('PATCH', '/' + base + '/' + id, body) : await api('POST', '/' + base, body);
      if (kind === 'rbac/users' && !editing) { prompt('Copy this admin token now. It will not be shown again.', saved.user_token); }
      toast(editing ? 'Saved changes' : 'Created ' + ent.one);
      location.hash = parent ? back : '#/' + kind + '/' + saved.id;
    } catch (err) { if (err.status === 401) return; showErrors(f, banner, err); }
  } }, banner,
    kind === 'plugins' ? h('div', { class: 'field' }, h('label', {}, 'plugin'), h('input', { value: pluginName, disabled: true })) : null,
    main.map(c => c.el), configCtl ? configCtl.el : null,
    rest.length ? h('details', { class: 'more' }, h('summary', {}, 'Advanced settings (' + rest.length + ')'), rest.map(c => c.el)) : null,
    h('div', { class: 'actions' }, h('button', { class: 'primary' }, editing ? 'Save changes' : 'Create ' + ent.one), h('a', { class: 'btn', href: back }, 'Cancel')));
  shell(parent ? parent.kind : kind, crumbs(['#/' + (parent ? parent.kind : kind), ENT[parent ? parent.kind : kind].title]),
    header((editing ? 'Edit ' : 'New ') + ent.one + (kind === 'plugins' ? ': ' + pluginName : '')), h('div', { class: 'panel pad' }, f));
}
const PLUGIN_ABOUT = { 'openid-connect': 'Sign users in or validate tokens with an OIDC identity provider', saml: 'Single sign-on with a SAML 2.0 identity provider',
  'key-auth': 'API keys in a header or query string', 'basic-auth': 'Username and password', jwt: 'Verify signed JSON Web Tokens', acl: 'Allow or deny consumer groups',
  'rate-limiting': 'Cap requests per second, minute, hour…', cors: 'Cross-origin resource sharing', 'ip-restriction': 'Allow or deny IP ranges', 'bot-detection': 'Block by user agent',
  'request-size-limiting': 'Reject large request bodies', 'request-termination': 'Answer without calling the service', 'request-transformer': 'Rewrite the request',
  'response-transformer': 'Rewrite the response', 'correlation-id': 'Tag requests with an ID', 'http-log': 'Send request logs to an HTTP endpoint', 'file-log': 'Append request logs to a file',
  prometheus: 'Expose metrics at /metrics' };
async function pluginPicker(query) {
  const names = (await api('GET', '/plugins/enabled')).enabled_plugins;
  const q = query.toString();
  shell('plugins', crumbs(['#/plugins', 'Plugins']), header('New plugin', 'Choose what the plugin should do. You can scope it to a service, route or consumer on the next step.'),
    h('div', { class: 'picker' }, names.map(n => h('button', { onclick: () => { location.hash = '#/plugins/new?name=' + n + (q ? '&' + q : ''); } }, h('b', {}, n), h('small', {}, PLUGIN_ABOUT[n] || '')))));
}

// ---------- import / export ----------
async function configPage() {
  const ta = h('textarea', { rows: 22, spellcheck: 'false' }, (await api('GET', '/config')).config);
  shell('config', header('Import and export', 'The whole configuration as one declarative file, in the format Kong and decK use.'),
    h('div', { class: 'panel pad' }, ta, h('div', { class: 'actions' },
      h('button', { onclick: () => { const a = h('a', { href: URL.createObjectURL(new Blob([ta.value], { type: 'text/yaml' })), download: 'kong.yml' }); a.click(); } }, 'Download kong.yml'),
      h('button', { class: 'danger', onclick: async () => {
        if (!confirm('Replace the entire configuration with this file? Everything not in the file is deleted.')) return;
        try { await api('POST', '/config', { config: ta.value }); toast('Configuration replaced'); route(); } catch (e) { toast(e.message, true); }
      } }, 'Replace configuration with this file'))));
}

// ---------- router ----------
async function route() {
  const [path, qs] = (location.hash.slice(2) || '').split('?');
  const query = new URLSearchParams(qs || '');
  let seg = path.split('/').filter(Boolean).map(decodeURIComponent);
  if (seg[0] === 'rbac') seg = ['rbac/users', ...seg.slice(2)];
  try {
    if (!me) { try { me = await api('GET', '/auth/session'); } catch (e) { return showLogin(); } }
    if (!seg.length) return await overview();
    if (seg[0] === 'config') return await configPage();
    const kind = seg[0];
    if (!ENT[kind] || ENT[kind].nested) throw new Error('There is no page at this address.');
    if (seg.length === 1) return await list(kind, query);
    if (seg[1] === 'new') return await form(kind, null, query);
    if (seg.length === 2) return await detail(kind, seg[1]);
    if (seg[2] === 'edit') return await form(kind, seg[1], query);
    const parent = { kind, id: seg[1], base: kind + '/' + seg[1] }, kid = seg[2];
    if (!ENT[kid]) throw new Error('There is no page at this address.');
    if (seg[3] === 'new') return await form(kid, null, query, parent);
    if (seg[4] === 'edit') return await form(kid, seg[3], query, parent);
    if (seg[3]) return await detail(kid, seg[3], parent);
    location.hash = '#/' + kind + '/' + seg[1];
  } catch (e) {
    if (e.status === 401) return;
    shell(seg[0] || '', header('Something went wrong'), h('div', { class: 'alert' }, e.message), h('a', { class: 'btn', href: '#/' }, 'Back to overview'));
  }
}
window.addEventListener('hashchange', route);
route();
