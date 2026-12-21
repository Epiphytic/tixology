import { test } from 'node:test'
import assert from 'node:assert/strict'
import { rank } from './rank.mjs'

const policy = {
  work: { weight: 1, remaining: 120 },
  home: { weight: 2, remaining: 60 },
}
const capacity = {
  focus: 8,
  physical: 6,
  social: 6,
  minutes: 90,
  currency: 'CAD',
  capMinor: 500,
  location: 'desk',
  tools: ['pc'],
  objective: 'obligations',
}
const task = (id, extra = {}) => ({
  project: 'work',
  id,
  version: 1,
  eligible: true,
  minutes: 30,
  priority: 10,
  ...extra,
})
const view = (list) => list.map((row) => row.task.id)
test('assigned 255 wins within eligible project work, subject to hard constraints', () => {
  const tasks = [
    task('all', { effective: 100000 }),
    task('urgent', { priority: 255 }),
    task('high', { priority: 254 }),
    task('ineligible', { eligible: false, priority: 255 }),
    task('costly', { priority: 255, cost: { currency: 'CAD', minor: 501 } }),
    task('tired', { focus: 9, priority: 255 }),
  ]
  const { selected, deferred } = rank(tasks, capacity, policy)
  assert.deepEqual(view(selected), ['urgent', 'all', 'high'])
  assert.equal(deferred.length, 3)
  assert.ok(deferred.every((r) => r.reason))
  assert.equal(deferred.find((r) => r.task.id === 'costly').reason, 'budget')
  assert.equal(selected[0].reason, 'assigned 255')
})
test('bounded downstream work counts a shared descendant once', () => {
  const rows = [
    task('root'),
    task('b', { eligible: false, depends: ['root'] }),
    task('c', { eligible: false, depends: ['root'] }),
    task('d', { eligible: false, depends: ['b', 'c'] }),
  ]
  assert.equal(rank(rows, capacity, policy).selected[0].unlocks, 3)
  assert.equal(
    rank(rows, { ...capacity, objective: 'throughput' }, policy).selected[0]
      .unlocks,
    3,
  )
  assert.throws(() => rank([...rows, task('root')], capacity, policy))
})
test('project policy protects personal time even from assigned emergencies', () => {
  const tasks = [
    task('external', { priority: 255 }),
    task('personal', { project: 'home' }),
    task('blocked', { project: 'unknown', priority: 255 }),
  ]
  const result = rank(tasks, capacity, policy)
  assert.deepEqual(view(result.selected), ['personal', 'external'])
  assert.equal(result.deferred[0].reason, 'project')
  assert.equal(
    rank(tasks, capacity, { ...policy, work: { weight: 5, remaining: 0 } })
      .selected.length,
    1,
  )
  assert.equal(
    rank(tasks, { ...capacity, minutes: 0 }, policy).selected.length,
    0,
  )
})
test('goals choose different work deterministically and explain differences', () => {
  const tasks = [
    'income',
    'relief',
    'obligations',
    'strategy',
    'throughput',
  ].map((id) => task(id, { value: { [id]: 10 } }))
  for (const goal of tasks.map((t) => t.id)) {
    const choose = (input) =>
      rank(input, { ...capacity, objective: goal }, policy).selected
    const result = choose(tasks)
    assert.equal(result[0].task.id, goal)
    assert.match(result[0].reason, new RegExp(goal))
    assert.deepEqual(result, choose(tasks.toReversed()))
  }
})

test('urgent work wins across equally weighted projects, without bypassing budget', () => {
  const tasks = [
    task('regular', { project: 'home', effective: 3000 }),
    task('urgent', { priority: 255 }),
  ]
  assert.deepEqual(
    view(
      rank(tasks, capacity, { home: policy.work, work: policy.work }).selected,
    ),
    ['urgent', 'regular'],
  )
})

test('unknown interruptibility and malformed stress cannot bypass checks', () => {
  assert.throws(() => rank([task('x')], { ...capacity, stress: 'x' }, policy))
  assert.equal(
    rank([task('x')], { ...capacity, interruptions: true }, policy).selected
      .length,
    0,
  )
})
