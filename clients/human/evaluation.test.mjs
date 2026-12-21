import { test } from 'node:test'
import assert from 'node:assert/strict'
import { evaluate } from './evaluation.mjs'
test('repeatable competing objectives report outcomes without personal data', () => {
  const a = evaluate()
  assert.deepEqual(a, evaluate())
  assert.equal(a.length, 6)
  for (const result of a) {
    for (const k of [
      'missed',
      'overload',
      'switches',
      'unaffordable',
      'declined',
      'starved',
      'unlocked',
    ])
      assert.ok(Number.isSafeInteger(result[k]))
    assert.equal(result.overload, 0)
    assert.equal(result.unaffordable, 0)
    assert.ok(result.declined > 0)
  }
  assert.ok(a.some((r) => r.unlocked !== a[0].unlocked))
})
test('shared decline schedule and realized child completions', () => {
  const rows = evaluate()
  for (const row of rows) {
    assert.deepEqual(Object.keys(row).sort(), [
      'declined',
      'finishedChildren',
      'missed',
      'objective',
      'overload',
      'starved',
      'switches',
      'unaffordable',
      'unlocked',
    ])
    assert.ok(row.finishedChildren <= row.unlocked)
    assert.equal(row.declined, 30)
  }
  assert.ok(rows.some((row) => row.finishedChildren > 0))
})
