// Renders pages behind the real AuthGate in jsdom with a stubbed API.
import assert from 'node:assert/strict';
import { after, afterEach, beforeEach, test } from 'node:test';
import { JSDOM } from 'jsdom';
import { createServer } from 'vite';

const dom = new JSDOM('<div id="root"></div>', { url: 'http://localhost/' });
globalThis.window = dom.window;
globalThis.document = dom.window.document;
globalThis.Event = dom.window.Event; // jsdom does not dispatch events of Node's own class
globalThis.IS_REACT_ACT_ENVIRONMENT = true;
window.scrollTo = () => {};

const vite = await createServer({
  root: new URL('..', import.meta.url).pathname,
  logLevel: 'error',
  appType: 'custom',
  optimizeDeps: { noDiscovery: true },
  server: { middlewareMode: true, hmr: false, ws: false, watch: null },
});
after(() => vite.close());

const { act, createElement } = await import('react');
const { createRoot } = await import('react-dom/client');
const { AuthGate } = await vite.ssrLoadModule('/src/auth.tsx');
const { App } = await vite.ssrLoadModule('/src/App.tsx');
const { AccountPage } = await vite.ssrLoadModule('/src/pages/AccountPage.tsx');

let root;
let api; // "METHOD path" -> response body, or a function returning a Response
let sent;

beforeEach(() => {
  sent = [];
  globalThis.fetch = async (url, { method = 'GET' } = {}) => {
    const key = `${method} ${new URL(url, 'http://localhost').pathname}`;
    sent.push(key);
    const body = api[key];
    if (typeof body === 'function') return body();
    return body === undefined ? Response.json({ error: 'forbidden' }, { status: 403 }) : Response.json(body);
  };
  root = createRoot(document.getElementById('root'));
});

afterEach(() => act(async () => root.unmount()));

const settle = () => new Promise((r) => setTimeout(r, 0));
const render = (component) => act(async () => {
  root.render(createElement(AuthGate, null, createElement(component)));
  await settle();
});
const button = (text) => [...document.querySelectorAll('button')].find((b) => b.textContent === text);
const click = (el) => act(async () => {
  el.click();
  await settle();
});
const count = (key) => sent.filter((k) => k === key).length;

test('UsersPage rejects dot segments after trimming the name', async () => {
  const { UsersPage } = await vite.ssrLoadModule('/src/pages/UsersPage.tsx');
  const create = 'POST /api/v1/auth/users';
  api = {
    'GET /api/v1/auth/me': { user: 'admin', role: 'admin', via: 'session' },
    'GET /api/v1/auth/users': [],
    [create]: {},
  };
  await render(UsersPage);
  const [name, password] = document.querySelectorAll('form input');
  const fill = (input, value) => act(async () => {
    Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set.call(input, value);
    input.dispatchEvent(new window.Event('input', { bubbles: true }));
  });
  await fill(password, 'viewer-password');
  for (const value of ['.', ' .. ']) {
    await fill(name, value);
    await click(button('新建用户'));
    assert.equal(count(create), 0);
    assert.ok(document.querySelector('.error-banner'));
  }
  await fill(name, 'a.b');
  await click(button('新建用户'));
  assert.equal(count(create), 1);
});

test('AccountPage: one token is created while a request is pending', async () => {
  const create = 'POST /api/v1/auth/tokens';
  const pending = [];
  api = {
    'GET /api/v1/auth/me': { user: 'user_a', role: 'analyst', via: 'session' },
    'GET /api/v1/auth/tokens': [],
    [create]: () => new Promise((resolve) => pending.push(resolve)),
  };
  const reply = (body, status = 200) => act(async () => {
    pending.shift()(Response.json(body, { status }));
    await settle();
  });
  await render(AccountPage);
  const name = document.querySelector('input[placeholder^="用途"]');
  await act(async () => {
    Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set.call(name, 'export');
    name.dispatchEvent(new window.Event('input', { bubbles: true }));
  });

  // Two clicks before the page renders again.
  await act(async () => {
    button('创建').click();
    button('创建').click();
    await settle();
  });
  assert.equal(count(create), 1);
  assert.equal(button('创建').disabled, true);

  // A submit event does not depend on the disabled button.
  const submit = () => act(async () => {
    name.form.dispatchEvent(new window.Event('submit', { bubbles: true, cancelable: true }));
    await settle();
  });
  await submit();
  assert.equal(count(create), 1);

  // A failed request can be retried.
  await reply({ error: 'failed' }, 500);
  assert.equal(button('创建').disabled, false);
  await click(button('创建'));
  assert.equal(count(create), 2);
  await reply({ id: 'id_a', name: 'export', created_ns: 1, token: 'token_a' });
  assert.equal(document.querySelector('.token-secret code').textContent, 'token_a');

  // The name is empty again.
  await submit();
  assert.equal(count(create), 2);
});

const endpoints = {
  community_id: 'cid_a', transport: 'tcp', src_ip: '192.0.2.1', src_port: 1024, dst_ip: '192.0.2.2', dst_port: 80,
};
const alert = {
  ...endpoints, id: 'alert_a', ts_ns: 1, source: 'rule', type: 'alert', signature_id: 1, signature: 'signature_a',
  category: 'category_a', severity: 'low', severity_num: 3,
};
const flow = {
  ...endpoints, probe: '', first_seen_ns: 1, last_seen_ns: 2, total_packets: 1, total_bytes: 1, application_protocol: 'http',
};
const pages = (role) => ({
  'GET /api/v1/auth/me': { user: 'user_a', role, via: 'session' },
  'GET /api/v1/health': { status: 'ok', backend: 'local' },
  'GET /api/v1/overview': {
    window: '1h', generated_at_ns: 1, timeline: [], recent_alerts: [alert], top_flows: [flow],
    protocols: [{ protocol: 'http', flows: 1, bytes: 1, packets: 1 }],
    metrics: {
      bps: 0, pps: 0, active_flows: 0, total_flows: 0, dropped_packets: 0, drop_rate: 0, capture_cores: 1,
      alerts_total: 1, alerts_by_severity: {},
    },
  },
  'GET /api/v1/alerts': { items: [alert], total: 1, page: 1, page_size: 20, severity_counts: {} },
});
const open = async (role, path, overview = {}) => {
  window.history.replaceState(null, '', path);
  api = pages(role);
  Object.assign(api['GET /api/v1/overview'], overview);
  await render(App);
};
const row = (text) => [...document.querySelectorAll('tbody tr')].find((r) => r.textContent.includes(text));

const enterText = (input, value) => act(async () => {
  Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set.call(input, value);
  input.dispatchEvent(new window.Event('input', { bubbles: true }));
});
const search = async (text) => {
  const input = document.querySelector('.topbar-search input');
  await enterText(input, text);
  await act(async () => {
    input.form.dispatchEvent(new window.Event('submit', { bubbles: true, cancelable: true }));
    await settle();
  });
};
const ipFilter = () => document.querySelector('input[placeholder^="IP 地址"]');

test('topbar distinguishes a full IPv6 address from a Community ID v1', async () => {
  await open('analyst', '/');
  const ip = '2001:db8:1:2:3:4:5:6789';
  await search(ip);
  assert.equal(window.location.pathname, '/flows');
  assert.equal(ipFilter().value, ip);
  await search('1:abcdefghijklmnopqrstuvwxy+/=');
  assert.equal(window.location.pathname, '/flows/detail');
});

test('repeating a topbar search reapplies the IP and reloads flows', async () => {
  await open('analyst', '/');
  await search(endpoints.src_ip);
  for (const edit of [() => click(button('重置')), () => enterText(ipFilter(), endpoints.dst_ip), () => {}]) {
    await edit();
    const before = count('GET /api/v1/flows');
    await search(endpoints.src_ip);
    assert.equal(ipFilter().value, endpoints.src_ip);
    assert.equal(count('GET /api/v1/flows'), before + 1);
  }
});

// [page, element, the page it leads an analyst to]
const LINKS = [
  ['/', 'recent alert', () => row('signature_a'), '/flows/detail'],
  ['/', 'top flow', () => row('192.0.2.1:1024'), '/flows/detail'],
  ['/', 'protocol', () => document.querySelector('.proto-row'), '/flows'],
  ['/alerts', 'alert', () => row('signature_a'), '/flows/detail'],
  ['/alerts', 'flow button', () => button('关联会话'), '/flows/detail'],
];

for (const [path, name, find, target] of LINKS) {
  test(`${path}: ${name} opens ${target} for an analyst`, async () => {
    await open('analyst', path);
    await click(find());
    assert.equal(window.location.pathname, target);
  });

  test(`${path}: ${name} does not leave the page for a viewer`, async () => {
    await open('viewer', path);
    assert.ok(row('signature_a'));
    const el = find();
    if (el) await click(el);
    assert.equal(window.location.pathname, path);
    assert.equal(sent.some((k) => k.startsWith('GET /api/v1/flows')), false);
    assert.equal(document.querySelectorAll('tr.clickable').length, 0);
  });
}

test('/: a viewer can still open the alerts page', async () => {
  await open('viewer', '/');
  await click(button('全部告警 (1)'));
  assert.equal(window.location.pathname, '/alerts');
});

const pcapHeads = () => [...document.querySelectorAll('th')].filter((th) => th.textContent === 'PCAP').length;
const pcapLinks = () => document.querySelectorAll('a[href^="/api/v1/flows/pcap"]').length;

test('/: an analyst can download the PCAP of a top flow', async () => {
  await open('analyst', '/');
  assert.equal(pcapHeads(), 1);
  assert.equal(pcapLinks(), 1);
});

for (const path of ['/', '/alerts']) {
  test(`${path}: a viewer gets no PCAP column or link`, async () => {
    await open('viewer', path);
    assert.ok(row('signature_a'));
    assert.equal(pcapHeads(), 0);
    assert.equal(pcapLinks(), 0);
  });
}

for (const role of ['analyst', 'viewer']) {
  test(`/: the empty top flow row spans the table for the ${role} role`, async () => {
    await open(role, '/', { top_flows: [] });
    const cell = row('暂无会话').querySelector('td');
    assert.equal(cell.colSpan, cell.closest('table').querySelectorAll('th').length);
  });
}

const HEALTH = 'GET /api/v1/health';
const PILL = '.health-pill';
const degraded = () => Response.json({ status: 'degraded', backend: 'manager', error: 'store down' }, { status: 503 });

// Opens the overview as an admin and returns a function that runs the next
// scheduled health check.
const openWithHealth = async (t, health) => {
  let next;
  t.mock.method(window, 'setTimeout', (fn) => {
    next = fn;
    return 0;
  });
  window.history.replaceState(null, '', '/');
  api = { ...pages('admin'), [HEALTH]: health };
  await render(App);
  return () => act(async () => {
    next();
    await settle();
  });
};

test('App: a degraded manager keeps its name and the probe page', async (t) => {
  await openWithHealth(t, degraded);
  assert.equal(document.querySelector(PILL).title, '后端 manager (degraded)');
  assert.ok(button('探针管理'));
});

for (const [name, health] of [
  ['a network error', () => Promise.reject(new TypeError('failed'))],
  ['a response that is not JSON', () => new Response('unavailable', { status: 503 })],
  ['a JSON response without a backend', () => Response.json({ error: 'failed' }, { status: 502 })],
]) {
  test(`App: ${name} shows the backend as offline`, async (t) => {
    await openWithHealth(t, health);
    assert.equal(document.querySelector(PILL).title, '后端 offline (degraded)');
    assert.equal(button('探针管理'), undefined);
  });
}

test('App: the backend status follows later health checks', async (t) => {
  const check = await openWithHealth(t, () => Promise.reject(new TypeError('failed')));
  api[HEALTH] = degraded;
  await check();
  assert.equal(document.querySelector(PILL).title, '后端 manager (degraded)');
  api[HEALTH] = { status: 'ok', backend: 'manager' };
  await check();
  assert.equal(document.querySelector(PILL).title, '后端 manager (ok)');
  assert.ok(button('探针管理'));
  assert.equal(count(HEALTH), 3);
});

const FILES = 'GET /api/v1/files';
const openFiles = async (health) => {
  window.history.replaceState(null, '', '/files');
  api = {
    ...pages('analyst'),
    [HEALTH]: () => health,
    [FILES]: { items: [], total: 0, page: 1, page_size: 20 },
  };
  await render(App);
};

test('App: a sensor lists its files', async () => {
  await openFiles(Response.json({ status: 'ok', backend: 'local' }));
  assert.ok(button('文件还原'));
  assert.ok(count(FILES) > 0);
});

test('App: a manager has no files entry and requests no files', async () => {
  await openFiles(Response.json({ status: 'ok', backend: 'manager' }));
  assert.ok(!button('文件还原'));
  assert.equal(count(FILES), 0);
  assert.match(document.querySelector('main').textContent, /管理端不提供文件还原/);
});

test('App: the files entry waits for the backend', async () => {
  let reply;
  await openFiles(new Promise((r) => { reply = r; }));
  assert.ok(!button('文件还原'));
  assert.equal(count(FILES), 0);
  await act(async () => {
    reply(Response.json({ status: 'ok', backend: 'local' }));
    await settle();
  });
  assert.ok(button('文件还原'));
  assert.ok(count(FILES) > 0);
});

const ASSETS = 'GET /api/v1/assets';
const openAssets = async (health) => {
  window.history.replaceState(null, '', '/assets');
  api = {
    ...pages('analyst'),
    [HEALTH]: () => health,
    [ASSETS]: { items: [], total: 0, page: 1, page_size: 25 },
  };
  await render(App);
};

test('App: a backend with an asset inventory lists its assets', async () => {
  await openAssets(Response.json({ status: 'ok', backend: 'local', assets_enabled: true }));
  assert.ok(button('资产'));
  assert.ok(count(ASSETS) > 0);
});

test('App: without an asset inventory there is no entry and no request', async () => {
  await openAssets(Response.json({ status: 'ok', backend: 'local', assets_enabled: false }));
  assert.ok(!button('资产'));
  assert.equal(count(ASSETS), 0);
  assert.match(document.querySelector('main').textContent, /资产采集未启用/);
});

test('App: the assets entry waits for the backend', async () => {
  let reply;
  await openAssets(new Promise((r) => { reply = r; }));
  assert.ok(!button('资产'));
  assert.equal(count(ASSETS), 0);
  await act(async () => {
    reply(Response.json({ status: 'ok', backend: 'local', assets_enabled: true }));
    await settle();
  });
  assert.ok(button('资产'));
  assert.ok(count(ASSETS) > 0);
});

const changePassword = async (sessionAlive) => {
  const me = 'GET /api/v1/auth/me';
  const unauthorized = (error) => () => Response.json({ error }, { status: 401 });
  api = {
    [me]: { user: 'user_a', role: 'analyst', via: 'session' },
    'GET /api/v1/auth/tokens': [],
    'POST /api/v1/auth/password': unauthorized('wrong password'),
  };
  await render(AccountPage);
  if (!sessionAlive) api[me] = unauthorized('session expired');
  const inputs = document.querySelectorAll('input[type="password"]');
  await act(async () => {
    for (const el of inputs) {
      Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set.call(el, 'password-a');
      el.dispatchEvent(new window.Event('input', { bubbles: true }));
    }
  });
  await click(document.querySelector('form button[type="submit"]'));
};
const title = () => document.querySelector('.page-title')?.textContent;

test('AccountPage: a wrong current password shows an error and keeps the session', async () => {
  await changePassword(true);
  assert.equal(title(), '我的账户');
  assert.match(document.querySelector('form').textContent, /修改失败：wrong password/);
});

test('AccountPage: changing the password in an ended session leads to the login page', async () => {
  await changePassword(false);
  assert.equal(title(), undefined);
  assert.ok(document.querySelector('input[autocomplete="username"]'));
});

const ME = 'GET /api/v1/auth/me';
const USERS = 'GET /api/v1/auth/users';
const forbidden = () => Response.json({ error: 'requires role admin' }, { status: 403 });
const openAsAdmin = async (path, extra) => {
  window.history.replaceState(null, '', path);
  api = { ...pages('admin'), ...extra };
  await render(App);
  assert.ok(button('审计日志'));
};
const account = () => document.querySelector('.account > button').getAttribute('aria-label');
const assertAnalystMenu = () => {
  assert.equal(account(), '账户：user_a · 分析师');
  assert.ok(button('会话检索'));
  for (const name of ['用户管理', '审计日志', '探针管理']) assert.equal(button(name), undefined);
};

test('/users: role descriptions cover inventory, files and probe management', async () => {
  await openAsAdmin('/users', { [USERS]: [] });
  const summary = document.querySelector('.page-sub').textContent;
  assert.match(summary, /分析师[^·]*资产清单[^·]*文件还原[^·]*下载/);
  assert.match(summary, /管理员[^·]*管理端[^·]*探针/);
});

test('/users: changing the own role updates the menu', async () => {
  const user = { name: 'user_a', role: 'admin', disabled: false, created_ns: 1, tokens: [] };
  await openAsAdmin('/users', {
    [USERS]: [user],
    'PATCH /api/v1/auth/users/user_a': () => {
      api[ME] = { ...api[ME], role: 'analyst' };
      api[USERS] = forbidden;
      return Response.json({ ...user, role: 'analyst' });
    },
  });
  const select = row('user_a').querySelector('select');
  await act(async () => {
    Object.getOwnPropertyDescriptor(window.HTMLSelectElement.prototype, 'value').set.call(select, 'analyst');
    select.dispatchEvent(new window.Event('change', { bubbles: true }));
    await settle();
  });
  assertAnalystMenu();
});

// Each page requests its data through a different API helper.
for (const [name, key] of [
  ['用户管理', USERS],
  ['探针管理', 'GET /api/v1/fleet/probes'],
  ['会话检索', 'GET /api/v1/flows'],
]) {
  test(`${name}: a refused request updates the menu after another admin changed the role`, async () => {
    await openAsAdmin('/', { [HEALTH]: { status: 'ok', backend: 'manager' } });
    api[ME] = { ...api[ME], role: 'analyst' };
    api[key] = forbidden;
    await click(button(name));
    assertAnalystMenu();
  });
}

test('a refused request for the current user is not repeated', async () => {
  await openAsAdmin('/', {});
  api[ME] = forbidden;
  await click(button('用户管理'));
  assert.equal(count(ME), 2);
  assert.equal(account(), '账户：user_a · 管理员');
});

test('theme selection updates the document and stored preference', async () => {
  await openAsAdmin('/', {});
  await click(document.querySelector('.avatar'));
  for (const [label, theme] of [['深色', 'dark'], ['浅色', 'light']]) {
    await click(button(label));
    assert.equal(document.documentElement.dataset.theme, theme);
    assert.equal(window.localStorage.getItem('omniel-theme'), theme);
  }
  window.localStorage.clear();
});

test('password reset opens a masked form and discards input on cancel', async () => {
  await openAsAdmin('/users', { [USERS]: [{ name: 'user_b', role: 'viewer', created_ns: 1, tokens: [] }] });
  const dialog = document.querySelector('dialog');
  dialog.showModal = () => { dialog.open = true; };
  dialog.close = () => { dialog.open = false; dialog.dispatchEvent(new Event('close')); };
  await click(button('重置密码'));
  assert.ok(dialog.open);
  assert.match(dialog.textContent, /user_b/);
  const input = dialog.querySelector('input[type=password]');
  assert.equal(input.minLength, 10);
  input.value = 'discard';
  await click(button('取消'));
  assert.equal(input.value, '');
  assert.ok(!sent.some((s) => s.startsWith('PATCH')));
});

const platform = 'GET /api/v1/platform';
const inactive = { enabled: false, reporting: {}, queries: {}, lookupAvailable: true };

test('/link: only admins see the settings or request status', async () => {
  await open('analyst', '/link');
  assert.ok(!button('产品对接'));
  assert.equal(count(platform), 0);
});

test('/link: the manager owns the settings of enrolled probes', async () => {
  await openAsAdmin('/link', { [HEALTH]: { status: 'ok', backend: 'local', managed_probe: true } });
  assert.ok(!button('产品对接'));
  assert.equal(count(platform), 0);
});

test('/link: preview the destination locally before sending anything', async () => {
  await openAsAdmin('/link', { [platform]: inactive });
  assert.equal(document.querySelectorAll('.link-lines tr').length, 4);
  window.HTMLDialogElement.prototype.showModal = function () { this.open = true; };
  await click(button('接入 OpenXDR'));
  const input = document.querySelector('dialog input[type=password]');
  const enter = async (p) => {
    const header = Buffer.from(JSON.stringify({ u: 'https://platform.example', p, c: ['alerts', 'lookup'] })).toString('base64url');
    await act(async () => {
      Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set.call(input, 'oxl1.' + header + '.FAKE.FAKE');
      input.dispatchEvent(new Event('input', { bubbles: true }));
    });
  };
  await enter('other');
  assert.equal(button('确认接入').disabled, true);
  await enter('ndr');
  assert.equal(document.querySelector('dialog .origin').textContent, 'https://platform.example');
  assert.equal(button('确认接入').disabled, false);
  assert.equal(count('POST /api/v1/platform'), 0);
  await click(button('取消'));
  assert.equal(document.querySelector('dialog'), null);
});

test('/link: deployment overrides settings and foreign links are hidden', async () => {
  const block = { state: 'active', point: { label: 'test' }, url: 'https://other.example/' };
  await openAsAdmin('/link', { [platform]: {
    ...inactive, enabled: true, managed: true, url: 'https://platform.example', alerts: true,
    rows: [{ title: 'test', severity: 'high', result: { id: 'id', status: 'stored', block } }],
  } });
  assert.ok(!button('设置') && !button('重新接入') && !button('停用'));
  assert.ok(!document.querySelector('main a'));
  assert.match(document.querySelector('main').textContent, /已封锁/);
});

test('/link: check locked capabilities locally before exchange', async () => {
  await openAsAdmin('/link', { [platform]: {
    ...inactive, url: 'https://platform.example', managed: true, locked: ['alerts'], enabled: true, alerts: true,
  } });
  assert.ok(!button('设置'));
  window.HTMLDialogElement.prototype.showModal = function () { this.open = true; };
  await click(button('重新接入'));
  const input = document.querySelector('dialog input[type=password]');
  const enter = async (c) => {
    const header = Buffer.from(JSON.stringify({ u: 'https://platform.example', p: 'ndr', c })).toString('base64url');
    await act(async () => {
      Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set.call(input, 'oxl1.' + header + '.FAKE.FAKE');
      input.dispatchEvent(new Event('input', { bubbles: true }));
    });
  };
  await enter(['alerts', 'intel']);
  assert.match(document.querySelector('dialog [role=alert]').textContent, /告警上报.*移除部署变量/);
  assert.equal(button('确认接入').disabled, true);
  await enter(['intel']);
  assert.equal(button('确认接入').disabled, false);
  assert.equal(document.querySelector('dialog select'), null);
  assert.equal(count('POST /api/v1/platform'), 0);
});
