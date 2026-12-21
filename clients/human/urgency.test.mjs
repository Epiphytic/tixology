import test from 'node:test'
import assert from 'node:assert/strict'
import { latestStarts } from './urgency.mjs'

const minute = 60000
const day = (i) => Date.UTC(2027, 0, 4 + i, 9)
const close = (i) => day(i) + 8 * 60 * minute
const week = [0, 1, 2, 3, 4].map((i) => [day(i), close(i)])
const task = (id, minutes, depends = [], extra = {}) => ({
  id,
  minutes,
  depends,
  eligible: true,
  ...extra,
})

test('Friday deadline needs three working days, with no automatic release', () => {
  const graph = [
    task('prepare', 480),
    task('approve', 480, ['prepare']),
    task('submit', 480, ['approve'], {
      hard: close(4),
      soft: close(3),
      eligible: false,
    }),
  ]
  const result = latestStarts(graph, week, day(0))
  assert.equal(result.get('prepare').hard, day(2))
  assert.equal(result.get('prepare').soft, day(1))
  assert.equal(result.get('submit').eligible, false)
  assert.equal(result.get('submit').basis, 'estimate')
  graph[1].minutes += 60
  const late = latestStarts(graph, week, day(2))
  assert.equal(late.get('prepare').hard, close(1) - 60 * minute)
  assert.equal(late.get('submit').impossible, true)
})
test('parallel work shares one prerequisite and includes elapsed waiting time', () => {
  const graph = [
    task('common', 60),
    task('short', 30, ['common']),
    task('long', 120, ['common'], { wait: 30 }),
    task('ship', 60, ['short', 'long'], { hard: close(2) }),
  ]
  assert.equal(
    latestStarts(graph, week, day(0)).get('common').hard,
    close(2) - 270 * minute,
  )
  graph[2].minutes = null
  const incomplete = latestStarts(graph, week, day(0))
  assert.equal(incomplete.get('common').hard, null)
  assert.equal(incomplete.get('ship').unknown, true)
  assert.equal(incomplete.get('ship').impossible, false)
  graph[2].depends = ['ship']
  assert.throws(() => latestStarts(graph, week, day(0)))
})
test('local repeated shifts cross DST using independently resolved occurrences', () => {
  const hours = ['2027-03-13T09:00:00-08:00', '2027-03-14T09:00:00-07:00'].map(
    Date.parse,
  )
  const shifts = hours.map((t) => [t, t + 60 * minute])
  const tasks = shifts.map(([, hard], i) =>
    task('weekly/' + i, 60, [], { hard }),
  )
  const result = latestStarts(tasks, shifts, hours[0])
  assert.equal(
    result.get('weekly/1').hard - result.get('weekly/0').hard,
    23 * 60 * minute,
  )
  assert.equal(
    latestStarts(
      [task('big', 121, [], { hard: shifts[1][1] })],
      shifts,
      hours[0],
    ).get('big').impossible,
    true,
  )
})
test('incomplete context and absent estimates stay unknown', () => {
  for (const taskList of [
    [task('x', 60, ['missing'], { hard: close(1) })],
    [task('x', null, [], { hard: close(1) })],
  ]) {
    const x = latestStarts(taskList, week, day(0)).get('x')
    assert.equal(x.unknown, true)
    assert.equal(x.hard, null)
  }
  assert.throws(() => latestStarts([task('x', 30)], week.toReversed(), day(0)))
})
test('a missed deadline on one branch does not invalidate a later sibling', () => {
  const tasks = [
    task('common', 60),
    task('due', 90, ['common'], { hard: day(0) + 60 * minute }),
    task('later', 90, ['common'], { hard: close(4) }),
  ]
  const results = latestStarts(tasks, week, day(0))
  assert.equal(results.get('due').impossible, true)
  assert.equal(results.get('later').impossible, false)
})
test('empty milestone before an impossible shift has no finite start', () => {
  const result = latestStarts(
    [task('m', 0), task('a', 500, ['m'], { hard: close(0) })],
    week,
    day(0),
  )
  assert.equal(result.get('m').hard, null)
})
