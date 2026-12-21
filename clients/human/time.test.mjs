import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, realpathSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Worker } from 'node:worker_threads'
import { TimeBudget, suggestion } from './time.mjs'

const start = Date.UTC(2027, 0, 4, 18),
  minute = 60000
const slot = { project: 'work', start, end: start + 60 * minute }
const clock = () => start - minute
function setup(t) {
  const path = mkdtempSync(join(tmpdir(), 'human-budget-'))
  t.after(() => rmSync(path, { recursive: true }))
  return join(realpathSync(path), 'ledger.sqlite')
}

test('independent HIDs cannot both commit the same hour', async (t) => {
  const file = setup(t)
  const owner = new TimeBudget(file, clock)
  t.after(() => owner.close())
  const race = (id) =>
    new Promise((resolve, reject) => {
      const worker = new Worker(
        `
      const {parentPort,workerData:d} = require('node:worker_threads')
      import(d.module).then(({TimeBudget}) => {
        const ledger = new TimeBudget(d.file, () => d.slot.start - 60000)
        const result = ledger.commit(d.id,d.slot)
        ledger.close()
        parentPort.postMessage(result.state)
      })`,
        {
          eval: true,
          workerData: {
            module: new URL('./time.mjs', import.meta.url).href,
            file,
            id,
            slot,
          },
        },
      )
      worker.on('message', resolve)
      worker.on('error', reject)
    })
  assert.deepEqual(
    (await Promise.all([race('phone'), race('desktop')])).sort(),
    ['committed', 'conflict'],
  )
  assert.equal(owner.busy(start, slot.end).length, 1)
})

test('disconnect, expiry, cancellation and uncertain commit retries', (t) => {
  const file = setup(t)
  let now = clock()
  const a = new TimeBudget(file, () => now)
  assert.equal(suggestion(slot).state, 'tentative')
  assert.equal(a.hold('phone', slot, 1000).state, 'held')
  assert.equal(a.commit('other', slot).state, 'conflict')
  now += 1000
  assert.equal(a.commit('phone', slot).state, 'expired')
  assert.equal(a.commit('other', slot).state, 'committed')
  a.close()
  const b = new TimeBudget(file, () => now)
  t.after(() => b.close())
  assert.equal(b.commit('other', slot).state, 'committed')
  assert.throws(() => b.commit('other', { ...slot, project: 'family' }))
  assert.equal(b.cancel('other').state, 'cancelled')
  assert.equal(b.commit('other', slot).state, 'cancelled')
  assert.equal(b.hold('retry', slot, 1000).state, 'held')
  assert.equal(b.commit('retry', slot).state, 'committed')
  assert.equal(b.busy(start, slot.end).length, 1)
})

test('protected intervals, contingency and allocations are shared', (t) => {
  const a = new TimeBudget(setup(t), clock)
  t.after(() => a.close())
  const policy = {
    start,
    end: start + 180 * minute,
    contingency: 30,
    projects: {
      work: { min: 30, target: 60, max: 90 },
      family: { min: 30, target: 60, max: 120 },
    },
  }
  assert.throws(() => a.configure({ ...policy, contingency: -1 }))
  a.configure(policy)
  assert.equal(a.balance('work').minimumRemaining, 30)
  a.protect('rest', [{ start: slot.end, end: slot.end + 15 * minute }])
  assert.equal(a.commit('first', slot).state, 'committed')
  assert.equal(a.balance('work').targetRemaining, 0)
  assert.equal(
    a.commit('second', { ...slot, start: slot.end, end: slot.end + minute })
      .state,
    'conflict',
  )
  const later = {
    ...slot,
    start: slot.end + 15 * minute,
    end: slot.end + 75 * minute,
  }
  assert.equal(a.commit('third', later).state, 'maximum')
  assert.equal(
    a.commit('fourth', { ...later, project: 'family', end: policy.end }).state,
    'contingency',
  )
  assert.equal(
    a.commit('fifth', { ...later, project: 'family' }).state,
    'committed',
  )
  assert.throws(() => a.configure({ ...policy, contingency: 100 }))
})

test('calendar recurrence uses resolved instants across DST and display zone changes', (t) => {
  const a = new TimeBudget(setup(t), clock)
  t.after(() => a.close())
  const intervals = ['2027-03-13T09:00:00-08:00', '2027-03-14T09:00:00-07:00']
    .map(Date.parse)
    .map((start) => ({ start, end: start + minute * 60 }))
  a.protect('daily', intervals)
  const [x, y] = a.busy(intervals[0].start, intervals[1].end)
  assert.equal(y.start - x.start, 23 * 60 * minute)
  assert.equal(
    a.commit('travel', {
      project: 'work',
      start: Date.parse('2027-03-14T12:00:00-04:00'),
      end: y.end,
    }).state,
    'conflict',
  )
  assert.throws(() => a.protect('overlap', [slot, intervals[1]]))
  assert.equal(a.busy(start, slot.end).length, 0)
  assert.throws(() => a.commit('bad', { ...slot, end: start }))
})

test('a late request cannot undo cancellation or revive an expired interval', (t) => {
  const a = new TimeBudget(setup(t), clock)
  t.after(() => a.close())
  assert.equal(a.cancel('offline').state, 'cancelled')
  assert.equal(a.commit('offline', slot).state, 'cancelled')
  assert.equal(
    a.hold('now', { ...slot, start: clock() }, 1000).state,
    'expired',
  )
  assert.equal(a.busy(clock(), slot.end).length, 0)
})

test('calendar changes report collisions and deletion releases the series', (t) => {
  const ledger = new TimeBudget(setup(t), clock)
  t.after(() => ledger.close())
  ledger.commit('existing', slot)
  const period = { start: slot.end, end: slot.end + minute }
  ledger.protect('series', [period])
  assert.throws(
    () => ledger.protect('series', [slot]),
    (e) => e.code === 'conflict' && e.ids.includes('task/existing'),
  )
  assert.equal(ledger.busy(period.start, period.end).length, 1)
  ledger.protect('series', [])
  assert.equal(ledger.busy(period.start, period.end).length, 0)
})
