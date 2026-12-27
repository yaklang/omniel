// Renders pages behind the real AuthGate in jsdom with a stubbed API.
import assert from 'node:assert/strict';
import { after, afterEach, beforeEach, test } from 'node:test';
import { JSDOM } from 'jsdom';
import { createServer } from 'vite';

const dom = new JSDOM('<div id="root"></div>', { url: 'http://localhost/' });
globalThis.window = dom.window;
globalThis.document = dom.window.document;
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

  await click(button('创建'));
  await click(button('创建'));
  assert.equal(count(create), 1);

  // A failed request can be retried.
  await reply({ error: 'failed' }, 500);
  assert.equal(button('创建').disabled, false);
  await click(button('创建'));
  assert.equal(count(create), 2);
  await reply({ id: 'id_a', name: 'export', created_ns: 1, token: 'token_a' });
  assert.equal(document.querySelector('.token-secret code').textContent, 'token_a');
});
