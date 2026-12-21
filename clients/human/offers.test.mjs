import test from 'node:test'
import assert from 'node:assert/strict'
import { Offers } from './offers.mjs'

const task = {
  origin: 'https://home.test',
  project: 'shared',
  id: 'plumber',
  version: 4,
  title: 'Book a plumber',
}
const window = {
  start: 100,
  end: 200,
  expected: 180,
  expires: 90,
  privateCalendar: 'secret',
  balance: 222,
}
test('household offers are opt-in projections and confer no authority', () => {
  for (const name of ['alex', 'sam']) {
    const c = new Offers(() => 10)
    const preview = c.preview(
      { ...task, privateProject: name + ' secret' },
      window,
    )
    assert.equal(JSON.stringify(c), '{}')
    assert.throws(() => c.confirm({ ...preview }, () => true))
    const offer = c.confirm(preview, () => true)
    assert.deepEqual(Object.keys(offer).sort(), [
      'end',
      'expected',
      'expires',
      'id',
      'start',
      'task',
    ])
    assert.equal(JSON.stringify(offer).includes('secret'), false)
    assert.equal(JSON.stringify(offer).includes('222'), false)
    assert.equal(offer.task.title, undefined)
    assert.equal(c.active(offer), true)
    c.withdraw(offer.id)
    assert.equal(c.active(offer), false)
  }
})
test('refusal, expired windows and changed availability invalidate approval', () => {
  let now = 10
  const c = new Offers(() => now)
  const p = c.preview(task, window, 'I can call at lunch')
  c.decline(p)
  assert.throws(() => c.confirm(p, () => true))
  assert.throws(() => c.confirm(c.preview(task, window), () => false))
  const offered = c.confirm(c.preview(task, window, 'At lunch'), () => true)
  assert.equal(offered.rationale, 'At lunch')
  c.recheck(() => false)
  assert.equal(c.active(offered), false)
  now = 90
  assert.throws(() => c.preview(task, window))
})
