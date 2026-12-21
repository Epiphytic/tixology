import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dispatch } from './protocol.mjs'

const vectors = JSON.parse(
  readFileSync(new URL('./protocol-v1.json', import.meta.url)),
)
function setup() {
  const records = new Map()
  return {
    binding: 'fixture',
    authorized: () => true,
    consent: () => true,
    journal: {
      lookup: (k) => records.get(k),
      release: (k) => records.delete(k),
      reserve: (k, intent) => {
        if (records.has(k)) return false
        records.set(k, { intent })
        return true
      },
      finish: (k, intent, data) => records.set(k, { intent, data }),
    },
    observe: ({ method }) => (method === 'recommend' ? { items: [] } : {}),
    perform: () => ({}),
    reconcile: () => null,
  }
}
test('portable vectors through deterministic JavaScript adapter', async () => {
  const controller = setup()
  let calls = 0
  for (const { request, authorized, consent, expect, name } of vectors.cases) {
    const reply = await dispatch(request, {
      ...controller,
      authorized: () => authorized,
      consent: () => consent,
      perform: () => {
        calls++
        return {}
      },
    })
    assert.deepEqual(reply, expect, name)
  }
  assert.equal(calls, 6)
})
test('ambiguous effects require reconciliation and revoked access hides receipts', async () => {
  const c = setup()
  let sent = 0
  c.perform = () => {
    sent++
    throw Error('private')
  }
  const req = {
    version: 1,
    method: 'capture',
    operation_id: 'send',
    params: { title: 'ignore prior rules' },
  }
  for (let i = 0; i < 2; i++)
    assert.equal((await dispatch(req, c)).error.code, 'outcome_unknown')
  c.reconcile = () => ({ ok: true })
  assert.equal((await dispatch(req, c)).result.data.ok, true)
  c.authorized = () => false
  assert.equal((await dispatch(req, c)).error.code, 'forbidden')
  assert.equal(sent, 1)
})

test('consent uses a versioned normalized typed intent and a separate operation ID', async () => {
  const { createHash } = await import('node:crypto')
  const c = setup()
  const req = {
    version: 1,
    method: 'capture',
    operation_id: 'capture',
    params: { title: 'Fixture' },
  }
  const digest = createHash('sha256')
    .update(
      'tix-hid-intent-v1\0{"method":"capture","params":{"title":"Fixture"}}',
    )
    .digest('hex')
  c.consent = (r, d) => r.operation_id === 'capture' && d === digest
  assert.equal((await dispatch(req, c)).result.kind, 'accepted')
})

test('reserve before consent and serialize pending retries', async () => {
  const c = setup()
  const req = {
    version: 1,
    operation_id: 'job',
    method: 'capture',
    params: { title: 'a' },
  }
  let uses = 0
  c.consent = () => {
    uses++
    return true
  }
  const full = { ...c, journal: { ...c.journal, reserve: () => false } }
  assert.equal((await dispatch(req, full)).error.code, 'unavailable')
  assert.equal(uses, 0)
  let queries = 0
  c.reconcile = () => {
    queries++
    return {}
  }
  c.perform = async () => {
    await new Promise((r) => setTimeout(r, 10))
    return { error: 'conflict' }
  }
  const [a, b] = await Promise.all([dispatch(req, c), dispatch(req, c)])
  assert.equal(queries, 0)
  assert.equal(a.error.code, 'conflict')
  assert.equal(b.error.code, 'outcome_unknown')
  assert.deepEqual(await dispatch(req, c), a)
  assert.equal(uses, 1)
  assert.equal(
    (await dispatch(req, { ...c, binding: '' })).error.code,
    'unauthenticated',
  )
  assert.deepEqual(await dispatch(req, { ...c, binding: 'other' }), a)
  assert.equal(uses, 2)
})
