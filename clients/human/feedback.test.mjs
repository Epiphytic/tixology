import { test } from 'node:test'
import assert from 'node:assert/strict'
import { Feedback } from './feedback.mjs'
const task = {
  origin: 'https://home.test',
  project: 'shared',
  id: 'paint',
  minutes: 60,
  confidence: 0.4,
}
const actual = { minutes: 30, energy: -2, emotional: 4, reward: 7 }
test('sparse observations stay personal, revisions and erasure are explicit', () => {
  const a = new Feedback(),
    b = new Feedback()
  const first = a.record(task, actual)
  b.record(task, { ...actual, minutes: 100 })
  assert.equal(a.estimate(task).minutes, 60)
  assert.equal(a.estimate(task).sampleSize, 1)
  for (let i = 0; i < 3; i++) {
    a.record(task, actual)
    b.record(task, { ...actual, minutes: 100 })
  }
  assert.equal(a.estimate(task).minutes, 30)
  assert.equal(b.estimate(task).minutes, 100)
  assert.equal(a.estimate(task).recovery, 2)
  a.correct(first, { ...actual, minutes: 500 })
  assert.equal(a.estimate(task).minutes, 30)
  assert.equal(a.export()[0].original.confidence, 0.4)
  assert.equal(a.export()[0].actual.minutes, 500)
  assert.equal(task.minutes, 60)
  assert.equal(JSON.stringify(a), '{}')
  a.enabled(false)
  assert.equal(a.record(task, actual), null)
  assert.equal(a.estimate(task).minutes, 60)
  a.clear()
  assert.equal(a.export().length, 0)
  assert.equal(b.export().length, 4)
})
test('deferral can suggest a smaller step with no penalty, and bad predictions are visible', () => {
  const profile = new Feedback()
  for (let i = 0; i < 3; i++) profile.defer(task)
  assert.equal(profile.estimate(task).smallerStep, true)
  assert.equal(profile.estimate(task).minutes, 60)
  assert.equal(profile.estimate(task).sampleSize, 0)
  for (let i = 0; i < 3; i++) profile.record(task, actual)
  assert.equal(profile.estimate(task).bias, -30)
  assert.equal(
    profile.estimate({ ...task, project: 'different' }).sampleSize,
    0,
  )
  assert.throws(() => profile.record(task, { ...actual, reward: NaN }))
})

test('opting out prevents export and erasure resets past learning', () => {
  const c = new Feedback()
  c.record(task, actual)
  c.enabled(false)
  assert.deepEqual(c.export(), [])
  c.clear()
  c.enabled(true)
  assert.equal(c.estimate(task).sampleSize, 0)
})
