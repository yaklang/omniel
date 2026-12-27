import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildPCAPUrl } from '../src/api.ts';

const range = (...args) => {
  const query = new URL(buildPCAPUrl('1:x', ...args), 'http://localhost').searchParams;
  return [query.get('start_ns'), query.get('end_ns')];
};

test('the time range covers the first and last packet despite rounding', () => {
  for (let i = 0n; i < 2000n; i++) {
    const ns = 1766770000123456789n + i * 1000003n;
    const parsed = JSON.parse(String(ns)); // as in an API response
    const [start, end] = range(parsed, parsed).map(BigInt);
    assert.ok(start <= ns && ns <= end, `${ns} is outside ${start}..${end}`);
    assert.ok(end - start <= 1024n, `${start}..${end} is too wide`);
  }
});

test('a link without times has no time range', () => {
  assert.deepEqual(range(), [null, null]);
});
