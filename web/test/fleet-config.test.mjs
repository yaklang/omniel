// Renders the real FleetPage in jsdom and settles its requests by hand, so a
// test decides the order in which responses arrive. Never pass a DOM node to
// assert.equal: on failure Node prints the whole object graph behind it.
import assert from 'node:assert/strict';
import { after, afterEach, beforeEach, test } from 'node:test';
import { JSDOM } from 'jsdom';
import { createServer } from 'vite';

const dom = new JSDOM('<div id="root"></div>', { url: 'http://localhost/' });
globalThis.window = dom.window;
globalThis.document = dom.window.document;
globalThis.IS_REACT_ACT_ENVIRONMENT = true;

const vite = await createServer({
  root: new URL('..', import.meta.url).pathname,
  logLevel: 'error',
  appType: 'custom',
  optimizeDeps: { noDiscovery: true },
  server: { middlewareMode: true, hmr: false, ws: false, watch: null },
});
after(() => vite.close());

const { StrictMode, act, createElement } = await import('react');
const { createRoot } = await import('react-dom/client');
const { FleetPage } = await vite.ssrLoadModule('/src/pages/FleetPage.tsx');

const CONFIG = '/api/v1/fleet/config/';
const revision = (n, yaml) => ({ revision: n, yaml, at: '2026-01-01T00:00:00Z' });
const scopeView = (yaml) => ({ scope: 'global', current: revision(2, yaml), history: [revision(2), revision(1)] });

let root;
let requests;

beforeEach(() => {
  requests = [];
  globalThis.fetch = (url, { method }) => {
    if (url === '/api/v1/fleet/probes') return Promise.resolve(Response.json([{ name: 'probe_a', status: 'never' }]));
    if (url === '/api/v1/fleet/info') return Promise.resolve(new Response(null, { status: 503 }));
    return new Promise((resolve) => {
      requests.push({ method, url, reply: (body, status = 200) => act(async () => {
        resolve(Response.json(body, { status }));
        await new Promise((r) => setTimeout(r, 0));
      }) });
    });
  };
  root = createRoot(document.getElementById('root'));
});

afterEach(() => act(async () => root.unmount()));

const render = (node) => act(async () => root.render(node));
const page = () => createElement(FleetPage);
const sent = (method, path) => requests.filter((r) => r.method === method && r.url === CONFIG + path);
const editor = () => document.querySelector('textarea');
const button = (text) => [...document.querySelectorAll('button')].find((b) => b.textContent === text);
const historyRow = (n) => [...document.querySelectorAll('tr.clickable')].find((r) => r.textContent.startsWith(`v${n}`));

const enter = (el, value, event) => act(async () => {
  Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el), 'value').set.call(el, value);
  el.dispatchEvent(new window.Event(event, { bubbles: true }));
});
const type = (value) => enter(editor(), value, 'input');
// Clicks within one act run before React renders again.
const click = (...els) => act(async () => els.forEach((el) => el.click()));

test('a superseded load neither unlocks the editor nor replaces input', async () => {
  await render(createElement(StrictMode, null, page()));
  const [stale, current] = sent('GET', 'global');
  await stale.reply(scopeView('stale: 1'));
  assert.equal(editor().readOnly, true);
  assert.equal(editor().value, '');

  await current.reply(scopeView('server: 1'));
  assert.equal(editor().readOnly, false);
  assert.equal(editor().value, 'server: 1');
});

test('a late superseded load leaves input and a running save alone', async () => {
  await render(createElement(StrictMode, null, page()));
  const [stale, current] = sent('GET', 'global');
  await current.reply(scopeView('server: 1'));
  await type('user: 1');
  await click(button('保存新版本'));
  await stale.reply({ error: 'stale failure' }, 500);
  assert.equal(editor().value, 'user: 1');
  assert.equal(button('保存新版本').disabled, true);
  assert.ok(document.querySelector('.error-banner') === null);
});

test('only the first of two actions in one batch is sent', async () => {
  await render(page());
  await sent('GET', 'global')[0].reply(scopeView('server: 1'));
  await click(historyRow(1), historyRow(2), button('保存新版本'));
  assert.deepEqual(requests.slice(1).map((r) => r.method + r.url), [`GET${CONFIG}global/1`]);

  await requests[1].reply(revision(1, 'old: 1'));
  assert.equal(editor().value, 'old: 1');
  assert.equal(editor().readOnly, false);
});

test('a save finishing after a scope switch does not touch the new scope', async () => {
  await render(page());
  await sent('GET', 'global')[0].reply(scopeView('server: 1'));
  await click(button('保存新版本'));
  await enter(document.querySelector('select'), 'probe_a', 'change');
  await sent('PUT', 'global')[0].reply(revision(3));
  assert.equal(sent('GET', 'global').length, 1);
  assert.equal(editor().value, '');
  assert.equal(editor().readOnly, true);
});

test('a save keeps the text and reloads the history', async () => {
  await render(page());
  await sent('GET', 'global')[0].reply(scopeView('server: 1'));
  await type('user: 1');
  await click(button('保存新版本'));
  await sent('PUT', 'global')[0].reply(revision(3));
  await sent('GET', 'global')[1].reply({ ...scopeView('user: 1'), history: [revision(3)] });
  assert.equal(editor().value, 'user: 1');
  assert.equal(editor().readOnly, false);
  assert.ok(historyRow(3));
  assert.ok(document.querySelector('.text-teal'));

  await click(button('保存新版本'));
  await sent('PUT', 'global')[1].reply({ error: 'invalid' }, 400);
  assert.equal(document.querySelector('.error-banner').textContent, 'invalid');
  assert.ok(document.querySelector('.text-teal') === null);
});

test('a failed load can be retried', async () => {
  await render(page());
  await sent('GET', 'global')[0].reply({ error: 'unavailable' }, 503);
  assert.equal(editor().readOnly, true);
  await click(button('重试'));
  await sent('GET', 'global')[1].reply(scopeView('server: 1'));
  assert.equal(editor().value, 'server: 1');
  assert.equal(editor().readOnly, false);
  assert.ok(button('重试') === undefined);
});
