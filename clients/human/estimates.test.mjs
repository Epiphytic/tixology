import { test } from 'node:test'
import assert from 'node:assert/strict'
import { PersonalEstimates } from './estimates.mjs'

const task = { origin: 'https://dev.example', project: 'qa', id: 'tea', version: 2,
  document: { human_work: {version: 1, provenance: 'estimated', difficulty: 5} } }

test('local overrides never mutate a shared record or serialize with it', () => {
  const a = new PersonalEstimates(), b = new PersonalEstimates()
  const before = JSON.stringify(task)
  a.set(task, {difficulty: 9, emotional_cost: 0, relative_reward: null})
  b.set(task, {difficulty: 2})
  assert.equal(a.forPlanning(task).difficulty, 9)
  assert.equal(b.forPlanning(task).difficulty, 2)
  assert.equal(a.forPlanning({...task, project:'other'}).difficulty, 5)
  assert.equal(a.forPlanning({...task, origin:'https://else.example'}).difficulty, 5)
  assert.equal(a.forPlanning(task).emotional_cost, 0)
  assert.equal(a.forPlanning(task).relative_reward, null)
  assert.equal(JSON.stringify(task), before)
  assert.equal(JSON.stringify(a), '{}')
  for (const channel of ['export','notification','search','log','prompt']) {
    assert.equal(JSON.stringify(a.shared(task, channel)), before)
    assert.throws(() => a.shared(a.forPlanning(task), channel))
  }
  assert.throws(() => a.set(task, {capacity: 6}))
  assert.throws(() => a.set(task, {difficulty: 0}))
  a.clear()
  assert.equal(a.forPlanning(task).difficulty, 5)
})

test('only selected estimates leave after confirming a current preview', () => {
  const a = new PersonalEstimates(), b = new PersonalEstimates()
  a.set(task, {emotional_cost: 0, relative_reward: 9})
  const p = a.preview(task,['emotional_cost'])
  assert.deepEqual(p.changes, {emotional_cost: 0})
  assert.throws(() => a.preview(task,['history']))
  assert.throws(() => a.confirm(task, {...p}))
  assert.throws(() => b.confirm(task,p))
  assert.throws(() => a.confirm({...task,version:3},p))
  assert.throws(() => a.confirm({...task,id:'other'},p))
  assert.throws(() => {p.changes.emotional_cost = 1})
  const patch = a.confirm(task,p)
  assert.equal(patch.expected_version,2)
  assert.deepEqual(patch.human_work,{version:1,provenance:'estimated',difficulty:5,emotional_cost:0})
  assert.throws(() => a.confirm(task,p))
  const stale = a.preview(task,['relative_reward'])
  a.set(task,{relative_reward:3})
  assert.throws(() => a.confirm(task,stale))
})

test('reject drift and skew and keep pre-approval estimates out of JSON', () => {
  const a = new PersonalEstimates()
  for (const bad of [NaN, 1.5, 11]) assert.throws(() => a.set(task,{difficulty:bad}))
  a.set(task,{social_effort:null})
  const preview = a.preview(task,['social_effort'])
  assert.equal(preview.changes.social_effort,null)
  assert.equal(JSON.stringify(preview).includes("social_effort"),false)
  assert.equal(JSON.stringify(a.forPlanning(task)), '{}')
  for (const provenance of ['observed','authored','imported']) {
    const drift = {...task,document:{human_work:{version:1,provenance}}}
    assert.throws(() => a.confirm(drift,preview))
    assert.throws(() => a.preview(drift,['social_effort']))
  }
  for (const document of [{ticket_schema_version:2}, {human_work:{version:2,difficulty:9}}]) {
    assert.throws(() => a.preview({...task,document},['social_effort']))
    assert.equal(a.forPlanning({...task,document}).difficulty,undefined)
  }
  a.clear()
  assert.throws(() => a.confirm(task,preview))
})
