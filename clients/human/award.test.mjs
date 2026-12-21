import { test } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, realpathSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Offers } from './offers.mjs'
import { TimeBudget } from './time.mjs'
import { award, recover } from './award.mjs'

function setup(t) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'award-')))
  const claims = new Map(),
    attempts = []
  let now = 1
  const service = {
    claim: async ({ task, operation }) => {
      attempts.push(operation)
      if (task.version !== 2 || claims.has(task.id)) return 'refused'
      claims.set(task.id, operation)
      return 'claimed'
    },
    lookup: async ({ task, operation }) =>
      claims.get(task.id) === operation ? 'claimed' : 'unknown',
  }
  const ledgers = new Set()
  function person(name) {
    const offers = new Offers(() => now)
    const ledger = new TimeBudget(join(dir, name), () => now)
    ledgers.add(ledger)
    return {
      ledger,
      offers,
      service,
      approved: () => true,
      authorized: () => true,
    }
  }
  function propose(user, id = 'plumber', version = 2) {
    const draft = user.offers.preview(
      { origin: 'https://house.test', project: 'home', id, version },
      { start: 100, end: 200, expected: 180, expires: 90 },
    )
    return user.offers.confirm(draft, () => true)
  }
  t.after(() => {
    for (const l of ledgers) l.close()
    rmSync(dir, { recursive: true })
  })
  return {
    person,
    propose,
    attempts,
    claims,
    restart: (u) => {
      u.ledger.close()
      ledgers.delete(u.ledger)
    },
    advance: () => (now = 95),
  }
}

test('two households offers compete for one exact task and release losing time', async (t) => {
  const { person, propose, claims } = setup(t)
  const a = person('a'),
    b = person('b')
  const replies = await Promise.all([
    award(a, propose(a)),
    award(b, propose(b)),
  ])
  assert.deepEqual(replies.map((r) => r.state).sort(), ['claimed', 'refused'])
  assert.equal(claims.size, 1)
  assert.equal(
    a.ledger.busy(100, 200).length + b.ledger.busy(100, 200).length,
    1,
  )
})
test('two HIDs for one human cannot win different tasks in the same hour', async (t) => {
  const { person, propose, attempts } = setup(t)
  const a = person('same'),
    b = person('same')
  const outcomes = await Promise.all([
    award(a, propose(a)),
    award(b, propose(b, 'electrician')),
  ])
  assert.deepEqual(outcomes.map((r) => r.state).sort(), ['claimed', 'conflict'])
  assert.equal(attempts.length, 1)
})
test('crash after remote commit recovers without re-sending or releasing uncertain time', async (t) => {
  const { person, propose, restart, attempts } = setup(t)
  const a = person('a')
  const offer = propose(a)
  const send = a.service.claim
  a.service.claim = async (request) => {
    await send(request)
    throw Error('lost ack')
  }
  assert.equal((await award(a, offer)).state, 'unknown')
  assert.notEqual(attempts[0], offer.id)
  restart(a)
  const b = person('a')
  assert.equal(b.ledger.busy(100, 200).length, 1)
  const lookup = b.service.lookup
  b.service.lookup = async () => {
    throw Error('partition')
  }
  assert.equal((await recover(b, offer.id)).state, 'unknown')
  b.service.lookup = lookup
  b.authorized = () => false
  assert.equal((await recover(b, offer.id)).state, 'forbidden')
  b.authorized = () => true
  assert.equal((await recover(b, offer.id)).state, 'claimed')
  assert.equal(attempts.length, 1)
})
test('recheck approval, offer and project version before committing', async (t) => {
  const { person, propose, advance } = setup(t)
  const a = person('a')
  assert.equal((await award(a, propose(a, 'plumber', 1))).state, 'refused')
  assert.equal(a.ledger.busy(100, 200).length, 0)
  const offer = propose(a)
  a.approved = () => false
  assert.equal((await award(a, offer)).state, 'consent')
  a.approved = () => true
  advance()
  assert.equal((await award(a, offer)).state, 'expired')
})

test('startup finds a crash before dispatch and fences the unsent operation', async (t) => {
  const { person, propose, restart, attempts } = setup(t)
  const a = person('a')
  const { id, task, start, end, expires } = propose(a)
  a.ledger.beginAward(id, { start, end, project: 'house' }, task, expires)
  restart(a)
  const b = person('a')
  const { recoverPending } = await import('./award.mjs')
  let fences = 0
  b.service.fence = async (request) => {
    assert.notEqual(request.operation, id)
    assert.deepEqual(request.task, task)
    fences++
    return 'refused'
  }
  b.authorized = () => false
  assert.deepEqual(await recoverPending(b), [{ state: 'forbidden' }])
  assert.equal(fences, 0)
  b.authorized = () => true
  assert.deepEqual(await recoverPending(b), [{ state: 'refused' }])
  assert.equal(fences, 1)
  assert.deepEqual(await recoverPending(b), [])
  assert.equal(attempts.length, 0)
  assert.equal(b.ledger.busy(start, end).length, 0)
})
