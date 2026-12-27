import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildPCAPUrl } from '../src/api.ts';

const range = (...args) => {
  const query = new URL(buildPCAPUrl('1:x', ...args), 'http://localhost').searchParams;
  return [query.get('start_ns'), query.get('end_ns')];
};

test('the time range covers the first and last packet despite rounding', () => {
  // Powers of two are where the rounding step of a number doubles.
  for (const base of [2n ** 53n, 2n ** 60n, 1766770000123456789n, 2n ** 61n, 2n ** 62n]) {
    const step = BigInt(Math.ceil(Number(base) * Number.EPSILON));
    for (let i = -2000n; i < 2000n; i++) {
      const ns = base + i * 7n;
      const parsed = JSON.parse(String(ns)); // as in an API response
      const [start, end] = range(parsed, parsed).map(BigInt);
      assert.ok(start <= ns && ns <= end, `${ns} is outside ${start}..${end}`);
      assert.ok(end - start <= 6n * step, `${start}..${end} is too wide`);
    }
  }
});

test('times that are exact stay unchanged', () => {
  for (const ns of [1, 100, 255, 256, Number.MAX_SAFE_INTEGER]) {
    assert.deepEqual(range(ns, ns), [String(ns), String(ns)]);
  }
});

test('a link without times has no time range', () => {
  assert.deepEqual(range(), [null, null]);
});
