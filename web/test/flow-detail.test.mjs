// Renders the real FlowDetailPage in jsdom over a canned response.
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
const { FlowDetailPage } = await vite.ssrLoadModule('/src/pages/FlowDetailPage.tsx');

const { FlowsPage } = await vite.ssrLoadModule('/src/pages/FlowsPage.tsx');
const { ProtocolTree } = await vite.ssrLoadModule('/src/components/ProtocolTree.tsx');

let root;
beforeEach(() => { root = createRoot(document.getElementById('root')); });
afterEach(() => act(async () => root.unmount()));

const show = (protocolsTotal, alertsTotal) => act(async () => {
  globalThis.fetch = async () => Response.json({
    flow: { community_id: '1:x', transport: 'tcp', alert_count: alertsTotal },
    protocols: [{ id: 'p', protocol: 'dns', ts_ns: 1, summary: '', fields: {} }],
    protocols_total: protocolsTotal,
    alerts: [{ id: 'a', severity: 'low', signature: 's', ts_ns: 1 }],
  });
  root.render(createElement(FlowDetailPage, { communityId: '1:x', onBack() {} }));
  await new Promise((r) => setTimeout(r, 0));
});
const heads = () => [...document.querySelectorAll('.panel-head')].map((h) => h.textContent);

test('a partial event list shows the total and how many are listed', async () => {
  await show(300, 250);
  const [alerts, protocols] = heads();
  assert.match(alerts, /\(250\).*仅显示最新 1 条/);
  assert.match(protocols, /\(300 条事件\).*仅显示最新 1 条/);
  assert.equal(document.querySelector('.badge-critical').textContent, '250 条关联告警');
});

test('a complete event list has no such note', async () => {
  await show(1, 1);
  const [alerts, protocols] = heads();
  assert.match(alerts, /\(1\)/);
  assert.match(protocols, /\(1 条事件\)/);
  assert.doesNotMatch(alerts + protocols, /仅显示/);
});

for (const [name, render, selector, text] of [
  ['flow detail', () => show(1, 1), '.head-actions button', '1:x'],
  ['flow list', () => act(async () => {
    globalThis.fetch = async () => Response.json({ items: [{ community_id: '1:x' }], total: 1, page_size: 15 });
    root.render(createElement(FlowsPage, { manager: false, onOpenFlow: assert.fail }));
  }), '.cid-chip', '1:x'],
  ['protocol fields', () => act(async () => {
    root.render(createElement(ProtocolTree, { fields: { a: 1 } }));
  }), '.pt-actions button:last-child', JSON.stringify({ a: 1 }, null, 2)],
]) {
  test(`${name} shows copy feedback only after the clipboard write settles`, async (t) => {
    const original = Object.getOwnPropertyDescriptor(navigator, 'clipboard');
    t.after(() => {
      if (original) Object.defineProperty(navigator, 'clipboard', original);
      else delete navigator.clipboard;
    });
    Object.defineProperty(navigator, 'clipboard', { configurable: true, writable: true, value: undefined });
    await render();
    const button = document.querySelector(selector);
    const click = () => act(async () => button.click());
    const idle = button.innerHTML;
    await click();
    assert.match(button.textContent, /复制失败/);

    const write = Promise.withResolvers();
    navigator.clipboard = { writeText(value) { assert.equal(value, text); return write.promise; } };
    await click();
    assert.equal(button.innerHTML, idle);
    await act(async () => write.resolve());
    assert.notEqual(button.innerHTML, idle);
    assert.doesNotMatch(button.textContent, /复制失败/);

    const earlier = Promise.withResolvers();
    navigator.clipboard.writeText = () => earlier.promise;
    await click();
    navigator.clipboard.writeText = async () => { throw new Error('denied'); };
    await click();
    assert.match(button.textContent, /复制失败/);
    await act(async () => earlier.resolve());
    assert.match(button.textContent, /复制失败/);
  });
}
