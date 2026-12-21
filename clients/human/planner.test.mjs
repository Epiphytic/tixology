import test from 'node:test'
import assert from 'node:assert/strict'
import { workspace } from './planner.mjs'

const start = Date.UTC(2027, 0, 1, 10)
function fixture(t) {
  let clock = start
  const w = workspace(() => clock)
  t.after(() => w.close())
  return { ...w, tick: (n) => (clock += n) }
}
test('independent projects, safe capture retry and explicit scope review', async (t) => {
  const w = fixture(t)
  const draft = {
    method: 'capture',
    project: 'home',
    title: 'Check drainage',
    op: 'offline',
  }
  await Promise.all([w.call(draft), w.call(draft)])
  const state = await w.call({ method: 'snapshot' })
  assert.equal(state.outcomes.length, 1)
  assert.equal(
    state.tasks.filter((x) => x.parent === state.outcomes[0].id).length,
    1,
  )
  assert.equal(
    (await w.call({ ...draft, project: 'studio' })).notice,
    'Review this change again.',
  )
  assert.equal(
    (await w.call({ ...draft, op: 'other', project: 'club' })).outcomes.length,
    1,
  )
  const scoped = await w.call({
    method: 'scope',
    id: state.outcomes[0].id,
    version: 1,
    project: 'home',
  })
  assert.equal(scoped.outcomes.length, 0)
  assert.ok(scoped.tasks.some((x) => x.title.includes('Check drainage')))
})
test('a read-only import blocks overlap, shared reservation moves and cancels', async (t) => {
  const w = fixture(t)
  const state = await w.call({ method: 'snapshot' })
  assert.equal(state.projects[0].name, state.projects[1].name)
  assert.equal(state.reservations[0].protected, true)
  const pick = state.choices[0]
  const first = await w.call({ method: 'start', ...pick.ref })
  const res = first.reservations.find((r) => !r.protected)
  assert.ok(res)
  const move = { method: 'move', id: res.id, version: res.version }
  assert.equal(
    (await w.call({ ...move, start: state.reservations[0].start })).notice,
    'That time is protected or already reserved.',
  )
  await w.call({ ...move, start: res.start + 3600000 })
  const moved = (await w.call({ method: 'snapshot' })).reservations.find(
    (r) => r.id === res.id,
  )
  assert.equal(moved.start, res.start + 3600000)
  const cancelled = await w.call({
    method: 'cancel',
    id: moved.id,
    version: moved.version,
  })
  assert.equal(cancelled.reservations.length, 1)
})
test('expiration cannot substitute a different task and human decisions release once', async (t) => {
  const w = fixture(t)
  const initial = await w.call({ method: 'snapshot' })
  const old = initial.choices[0]
  w.tick(360000)
  const expired = await w.call({ method: 'start', ...old.ref })
  assert.equal(expired.reservations.length, 1)
  assert.match(expired.notice, /again/)
  const r = {
    method: 'decide',
    id: initial.decisions[0].id,
    choice: 'approve',
    version: 1,
  }
  await w.call(r)
  assert.equal((await w.call(r)).released, 1)
})
test('later, delegate, context and capacity changes affect suggestions', async (t) => {
  const w = fixture(t)
  const initial = await w.call({ method: 'snapshot' })
  const later = await w.call({ method: 'later', ...initial.choices[0].ref })
  assert.notEqual(later.choices[0].ref.key, initial.choices[0].ref.key)
  const delegated = await w.call({
    method: 'delegate',
    ...later.choices[0].ref,
  })
  assert.ok(
    delegated.tasks.some((task) => task.status === 'delegation requested'),
  )
  assert.equal(
    (
      await w.call({
        method: 'capacity',
        minutes: 10,
        focus: 1,
        location: 'home',
      })
    ).choices.length,
    0,
  )
})

test('an expired recommendation cannot be renewed by the browser', async (t) => {
  const w = fixture(t)
  const old = (await w.call({ method: 'snapshot' })).choices[0]
  w.tick(360000)
  const renewed = await w.call({
    method: 'start',
    ...old.ref,
    expires: old.ref.expires + 360000,
  })
  assert.equal(renewed.reservations.length, 1)
})
test('scoping a scheduled action removes its reservation and preserves the parent', async (t) => {
  const w = fixture(t)
  await w.call({
    method: 'capture',
    project: 'home',
    title: 'Check roof',
    op: 'scope-1',
  })
  const p = await w.call({
    method: 'capacity',
    minutes: 15,
    focus: 2,
    location: 'home',
  })
  const target = p.choices.find((c) => c.task.parent)
  await w.call({ method: 'start', ...target.ref })
  const revised = await w.call({
    method: 'scope',
    id: target.task.parent,
    version: 1,
    project: 'home',
  })
  assert.equal(revised.reservations.length, 1)
  assert.equal(revised.scoped[0].title, 'Check roof')
})
