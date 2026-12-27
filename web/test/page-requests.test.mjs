// Renders the real query pages in jsdom and settles their requests by hand,
// so a test decides the order in which responses arrive.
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

const { act, createElement } = await import('react');
const { createRoot } = await import('react-dom/client');
const { FlowsPage } = await vite.ssrLoadModule('/src/pages/FlowsPage.tsx');
const { ProtocolsPage } = await vite.ssrLoadModule('/src/pages/ProtocolsPage.tsx');
const { AlertsPage } = await vite.ssrLoadModule('/src/pages/AlertsPage.tsx');
const { OverviewPage } = await vite.ssrLoadModule('/src/pages/OverviewPage.tsx');

let root;
let requests;

beforeEach(() => {
  requests = [];
  // Ignores the signal: a response may already be on its way when it aborts.
  globalThis.fetch = (url, { signal }) => new Promise((resolve) => {
    requests.push({
      query: new URL(url, 'http://localhost').searchParams,
      signal,
      reply: (body, status = 200) => act(async () => {
        resolve(Response.json(body, { status }));
        await new Promise((r) => setTimeout(r, 0));
      }),
    });
  });
  root = createRoot(document.getElementById('root'));
});

afterEach(() => act(async () => root.unmount()));

const render = (component) => act(async () => root.render(createElement(component, { manager: false })));
const button = (text) => [...document.querySelectorAll('button')].find((b) => b.textContent === text);
const click = (text) => act(async () => button(text).click());
const select = (value) => act(async () => {
  const el = [...document.querySelectorAll('select')].find((s) => [...s.options].some((o) => o.value === value));
  el.value = value;
  el.dispatchEvent(new window.Event('change', { bubbles: true }));
});
const total = () => document.querySelector('.pager strong').textContent;
const result = (n) => ({ items: [], total: n, page: 1, page_size: 15 });

for (const [component, submit, filter, param] of [
  [FlowsPage, '检索', 'dns', 'protocol'],
  [ProtocolsPage, '查询', 'dns', 'protocol'],
  [AlertsPage, '筛选', 'suricata', 'source'],
]) {
  test(`${component.name}: a search from a later page requests the first page once`, async () => {
    await render(component);
    await requests[0].reply(result(100));
    await click('下一页');
    await requests[1].reply(result(100));
    await click(submit);
    assert.deepEqual(requests.map((r) => r.query.get('page')), ['1', '2', '1']);
  });

  test(`${component.name}: a search on the first page requests it again`, async () => {
    await render(component);
    await requests[0].reply(result(100));
    await click(submit);
    assert.equal(requests.length, 2);
    await requests[1].reply(result(101));
    assert.equal(total(), '101');
  });

  test(`${component.name}: a superseded response is ignored`, async () => {
    await render(component);
    await requests[0].reply(result(100));
    await click(submit);
    await select(filter);
    const [, stale, current] = requests;
    assert.equal(current.query.get(param), filter);
    assert.equal(stale.signal.aborted, true);

    await stale.reply(result(200));
    assert.equal(total(), '100');
    assert.equal(button(submit).disabled, true);
    await current.reply(result(300));
    assert.equal(total(), '300');
    assert.equal(button(submit).disabled, false);
  });

  test(`${component.name}: a superseded failure is ignored`, async () => {
    await render(component);
    await select(filter);
    const [stale, current] = requests;
    await current.reply(result(300));
    await stale.reply({ error: 'stale' }, 500);
    assert.ok(document.querySelector('.error-banner') === null);
  });
}

test('OverviewPage: a refresh superseded by another window is ignored', async () => {
  const failure = (error) => [{ error }, 500];
  await render(OverviewPage);
  await requests[0].reply(...failure('initial'));
  await click('刷新');
  await click('24h');
  const [, stale, current] = requests;
  assert.equal(stale.query.get('window'), '1h');
  assert.equal(current.query.get('window'), '24h');
  assert.equal(stale.signal.aborted, true);

  await stale.reply(...failure('stale'));
  assert.ok(document.querySelector('.error-banner') === null);
  assert.equal(button('刷新').disabled, true);
  await current.reply(...failure('current'));
  assert.match(document.querySelector('.error-banner').textContent, /current/);
  assert.equal(button('刷新').disabled, false);
});
