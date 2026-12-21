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
