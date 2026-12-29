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
const { FlowsPage } = await vite.ssrLoadModule('/src/pages/FlowsPage.tsx');
const { ProtocolsPage } = await vite.ssrLoadModule('/src/pages/ProtocolsPage.tsx');
const { AlertsPage } = await vite.ssrLoadModule('/src/pages/AlertsPage.tsx');
const { OverviewPage } = await vite.ssrLoadModule('/src/pages/OverviewPage.tsx');
const { AuditPage } = await vite.ssrLoadModule('/src/pages/AuditPage.tsx');
const { FilesPage } = await vite.ssrLoadModule('/src/pages/FilesPage.tsx');
const { AssetsPage } = await vite.ssrLoadModule('/src/pages/AssetsPage.tsx');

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

for (const protocol of ['tcp', 'udp', 'postgresql', 'dns']) {
  test(`FlowsPage: the ${protocol} drilldown is visible and can be cleared`, async () => {
    await act(async () => root.render(createElement(FlowsPage, { manager: false, initialProtocol: protocol })));
    const filter = document.querySelector('option[value="dns"]').closest('select');
    assert.equal(requests[0].query.get('protocol'), protocol);
    assert.equal(filter.value, protocol);
    assert.equal(filter.selectedOptions[0].textContent, protocol.toUpperCase());
    assert.equal([...filter.options].filter((o) => o.value === protocol).length, 1);

    await click('重置');
    assert.equal(filter.value, '');
    assert.equal(requests.at(-1).query.has('protocol'), false);
  });
}

for (const component of [ProtocolsPage, AlertsPage]) {
  test(`${component.name}: PCAP links keep the VLAN and probe of their row`, async () => {
    const row = { ts_ns: 1, community_id: '1:x', severity: 'low', type: 'alert', protocol: 'dns' };
    await act(async () => root.render(createElement(component, { onOpenFlow() {} })));
    await requests[0].reply({
      ...result(3),
      items: [{ id: 'a', vlan: 10, probe: 'east', ...row }, { id: 'b', vlan: 0, ...row }, { id: 'c', ...row }],
    });
    const links = [...document.querySelectorAll('a[href*="/flows/pcap"]')].map((a) => new URL(a.href).searchParams);
    assert.deepEqual(links.map((q) => [q.get('community_id'), q.get('vlan'), q.get('probe')]),
      [['1:x', '10', 'east'], ['1:x', '0', null], ['1:x', null, null]]);
  });
}

test('AlertsPage: every alert source can be selected', async () => {
  await render(AlertsPage);
  for (const source of ['suricata', 'rule', 'intel']) {
    await select(source);
    assert.equal(requests.at(-1).query.get('source'), source);
  }
});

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

const overview = (buckets) => ({
  window: '1h', generated_at_ns: 1, protocols: [], recent_alerts: [], top_flows: [],
  timeline: Array.from({ length: buckets }, (_, i) => ({ ts_ns: i + 1, bps: 1, pps: 1, dropped_packets: 0 })),
  metrics: {
    bps: 0, pps: 0, active_flows: 0, total_flows: 0, dropped_packets: 0, drop_rate: 0, capture_cores: 1,
    alerts_total: 0, alerts_by_severity: {},
  },
});

for (const component of [ProtocolsPage, AlertsPage, OverviewPage]) {
  test(`${component.name}: only the manager shows the probe for each event`, async () => {
    const items = ['east', 'west'].map((probe) => ({
      id: 'same', probe, ts_ns: 1, severity: 'low', type: 'alert', protocol: 'dns', fields: { query: 'example.org' },
    }));
    await act(async () => root.render(createElement(component, { manager: true })));
    await requests[0].reply(component === OverviewPage
      ? { ...overview(1), recent_alerts: items }
      : { ...result(2), items });

    const table = document.querySelector('table');
    if (component === ProtocolsPage) {
      await act(async () => table.tBodies[0].rows[0].click());
      assert.equal(table.querySelectorAll('.pt-tree').length, 1);
      assert.equal(table.querySelector('td[colspan]').colSpan, table.tHead.rows[0].cells.length);
    }
    const column = [...table.querySelectorAll('th')].findIndex((th) => th.textContent === '探针');
    assert.ok(column >= 0);
    assert.deepEqual([...table.tBodies[0].rows].filter((row) => row.cells.length > 1)
      .map((row) => row.cells[column].textContent), ['east', 'west']);
    await render(component);
    assert.doesNotMatch(table.tHead.textContent, /探针/);
  });
}

for (const [component, action] of [
  [ProtocolsPage, 'button'],
  [AlertsPage, 'button'],
  [AlertsPage, 'row'],
  [OverviewPage, 'row'],
]) {
  test(`${component.name}: opening a flow via ${action} keeps the row's probe`, async () => {
    const opened = [];
    const onOpenFlow = (...args) => opened.push(args);
    const row = { id: 'a', ts_ns: 1, community_id: '1:x', probe: 'east', severity: 'low', type: 'alert', protocol: 'dns' };
    await act(async () => root.render(createElement(component, { manager: true, onOpenFlow })));
    await requests[0].reply(component === OverviewPage
      ? { ...overview(1), recent_alerts: [row] }
      : { ...result(1), items: [row] });

    if (action === 'row') await act(async () => document.querySelector('tr.clickable').click());
    else await click(component === ProtocolsPage ? '所属会话' : '关联会话');
    assert.deepEqual(opened, [['1:x', 'east']]);
  });
}

for (const manager of [false, true]) {
  test(`OverviewPage: ${manager ? 'fleet' : 'sensor'} drops are independent of the window`, async () => {
    await act(async () => root.render(createElement(OverviewPage, { manager })));
    for (const range of ['1h', '24h']) {
      if (range === '24h') await click(range);
      const data = overview(1);
      data.metrics.dropped_packets = 123;
      await requests.at(-1).reply({ ...data, window: range });
      const card = [...document.querySelectorAll('.kpi-card')].find((el) => el.textContent.includes('123 pkts'));
      assert.equal(card.querySelector('.kpi-label').textContent, manager ? '在线探针自启动累计丢包' : '自启动累计丢包');
      assert.match(card.textContent, /最近采样丢包率/);
      const chart = document.querySelector('.chart-box');
      await act(async () => chart.querySelector('rect').dispatchEvent(new window.MouseEvent('mouseover', { bubbles: true })));
      assert.doesNotMatch(chart.closest('section').textContent, /丢包/);
    }
  });
}

test('OverviewPage: windowed drop data retains its bucket readout', async () => {
  await act(async () => root.render(createElement(OverviewPage, { manager: false, windowedDrops: true })));
  const data = overview(1);
  data.metrics.dropped_packets = data.timeline[0].dropped_packets = 4;
  await requests[0].reply(data);
  assert.match(document.querySelector('.kpi-grid').textContent, /丢包统计 \(1h\)/);
  const hit = document.querySelector('.chart-svg rect[fill="transparent"]');
  await act(async () => hit.dispatchEvent(new window.MouseEvent('mouseover', { bubbles: true })));
  assert.match(document.querySelector('.chart-readout').textContent, /丢包 4/);
});

test('OverviewPage: a hovered bucket missing from the next window is no longer marked', async () => {
  await render(OverviewPage);
  await requests[0].reply(overview(3));
  const buckets = () => document.querySelectorAll('.chart-svg rect[fill="transparent"]');
  const markers = () => document.querySelectorAll('.chart-svg circle').length;
  await act(async () => buckets()[2].dispatchEvent(new window.MouseEvent('mouseover', { bubbles: true })));
  assert.equal(markers(), 1);

  await click('15m');
  await requests[1].reply(overview(2));
  assert.equal(buckets().length, 2);
  assert.equal(markers(), 0);
  assert.match(document.querySelector('.chart-readout').textContent, /悬停曲线/);
});

const auditEvent = (target) => ({ ts_ns: 1, ip: '192.0.2.1', action: 'query', target, status: 200 });

test('File downloads have a label and an action filter', async () => {
  await render(AuditPage);
  assert.equal(document.querySelector('option[value="file_download"]')?.textContent, '文件下载');
  await select('file_download');
  assert.equal(requests[1].query.get('action'), 'file_download');
  await requests[1].reply([{ ...auditEvent('file'), action: 'file_download' }]);
  assert.match(document.querySelector('tbody').textContent, /文件下载/);
});

test('AuditPage: a superseded response is ignored', async () => {
  await render(AuditPage);
  await requests[0].reply([]);
  await click('查询');
  await select('login');
  const [, stale, current] = requests;
  assert.equal(current.query.get('action'), 'login');
  assert.equal(stale.signal?.aborted, true);

  await current.reply([auditEvent('current')]);
  await stale.reply([auditEvent('stale')]);
  assert.match(document.querySelector('tbody').textContent, /current/);
});

test('AuditPage: a superseded failure is ignored', async () => {
  await render(AuditPage);
  await select('login');
  const [stale, current] = requests;
  await current.reply([auditEvent('current')]);
  await stale.reply({ error: 'stale' }, 500);
  assert.ok(document.querySelector('.error-banner') === null);
});

const file = (id) => ({
  ts_ns: 1, community_id: '', src_ip: '192.0.2.1', src_port: 80, dst_ip: '192.0.2.2', dst_port: 1024,
  protocol: 'http', direction: 'download', filename: id, size: 1, complete: true, sha256: id, storage: 'stored',
});
const asset = (id) => ({
  ip: id, hostnames: [], macs: [], os_hints: [], ics: [], vlans: [], services: [], domains: [], device: {},
  claims: [], subdevices: [], subdevices_total: 0, first_seen_ns: 1, last_seen_ns: 1, flows: 1,
  packets_out: 1, packets_in: 1, bytes_out: 1, bytes_in: 1,
});

for (const [component, param, row, detail] of [
  [FilesPage, 'sha256', file, (id) => ({ sha256: id, available: true, sightings: [file(id)], total: 1 })],
  [AssetsPage, 'ip', asset, asset],
]) {
  const ids = ['192.0.2.10', '192.0.2.20'];
  const open = (i) => act(async () => document.querySelectorAll('tr.clickable')[i].click());
  const shown = () => document.querySelector('.detail-hero .tuple-flow span')?.textContent;
  const list = async () => {
    await render(component);
    await requests[0].reply({ ...result(2), items: ids.map(row) });
  };

  test(`${component.name}: the detail view shows the row clicked last`, async () => {
    await list();
    await open(0);
    await open(1);
    const [, stale, current] = requests;
    assert.deepEqual([stale, current].map((r) => r.query.get(param)), ids);
    assert.equal(stale.signal?.aborted, true);

    await current.reply(detail(ids[1]));
    assert.equal(shown(), ids[1]);
    await stale.reply(detail(ids[0]));
    assert.equal(shown(), ids[1]);
  });

  test(`${component.name}: a superseded detail failure is ignored`, async () => {
    await list();
    await open(0);
    await open(1);
    const [, stale, current] = requests;
    await current.reply(detail(ids[1]));
    await stale.reply({ error: 'stale' }, 500);
    assert.ok(document.querySelector('.error-banner') === null);
  });

  test(`${component.name}: a closed detail view stays closed`, async () => {
    await list();
    await open(0);
    await requests[1].reply(detail(ids[0]));
    await open(1);
    await click('关闭');
    await requests[2].reply(detail(ids[1]));
    assert.equal(shown(), undefined);
  });

  test(`${component.name}: a row can be opened again`, async () => {
    await list();
    await open(0);
    await requests[1].reply({ error: 'failed' }, 500);
    await open(0);
    await requests[2].reply(detail(ids[0]));
    assert.equal(shown(), ids[0]);
    assert.ok(document.querySelector('.error-banner') === null);
  });
}
