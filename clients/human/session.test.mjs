import test from 'node:test'
import assert from 'node:assert/strict'
import { plan, respond } from './session.mjs'
import { TimeBudget } from './time.mjs'
import { mkdtempSync, realpathSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'

const start = Date.UTC(2027, 0, 1),
  min = 60000
const context = {
  minutes: 90,
  focus: 7,
  physical: 7,
  social: 7,
  capMinor: 500,
  currency: 'CAD',
  objective: 'relief',
}
const policy = { work: { weight: 1, remaining: 80 } }
const task = (id, extra = {}) => ({
  project: 'work',
  id,
  version: 1,
  eligible: true,
  minutes: 25,
  setup: 5,
  group: 'calls',
  ...extra,
})
const tasks = [
  task('a', { priority: 255, depletion: 2 }),
  task('b', { focus: 6 }),
  task('c', { group: 'desk', priority: 9 }),
  task('d', { minutes: 50, interruptible: true, minimum: 10 }),
]

test('90 minutes with batching, rest, switching, depletion and a protected margin', () => {
  const p = plan(tasks, context, policy, start, {
    reserve: 10,
    rest: 5,
    switching: 3,
  })
  assert.deepEqual(
    p.map((x) => x.task.id),
    ['a', 'd'],
  )
  assert.equal(p[0].end, start + 30 * min)
  assert.ok(p.at(-1).end <= start + 80 * min)
  assert.equal(p[1].work, 40)
  assert.equal(p[1].rest, 5)
  const next = plan(
    tasks.slice(1),
    { ...context, minutes: 32 },
    policy,
    start + 50 * min,
    { reserve: 5 },
  )
  assert.deepEqual(
    next.map((x) => x.task.id),
    ['d'],
  )
  assert.deepEqual(
    plan(tasks, context, policy, start, {
      busy: [{ start, end: start + 90 * min }],
    }),
    [],
  )
})
test('fresh review, no default claim, stale refusal and racing reservations', async (t) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'session-')))
  const ledger = new TimeBudget(join(dir, 'budget'), () => start - min)
  t.after(() => {
    ledger.close()
    rmSync(dir, { recursive: true })
  })
  const [choice] = plan(tasks, context, policy, start)
  const requests = []
  const adapter = {
    ledger,
    now: () => start - min,
    read: async () => tasks[0],
    claim: async () => {
      requests.push(1)
      return 'claimed'
    },
  }
  for (const action of ['decline', 'defer', 'delegate'])
    assert.equal(
      (await respond(plan(tasks, context, policy, start)[0], action, adapter))
        .state,
      action,
    )
  assert.equal(
    (
      await respond(choice, 'accept', {
        ...adapter,
        read: async () => task('a', { version: 2 }),
      })
    ).state,
    'replan',
  )
  assert.equal((await respond(choice, 'accept', adapter)).state, 'committed')
  assert.deepEqual(requests, [])
  const [other] = plan([task('other')], context, policy, start)
  assert.equal(
    (
      await respond(other, 'accept', {
        ...adapter,
        read: async () => other.task,
      })
    ).state,
    'replan',
  )
})
test('automatic claim needs explicit opt in and retains uncertain reservations', async (t) => {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'session-')))
  const ledger = new TimeBudget(join(dir, 'budget'), () => start - min)
  t.after(() => {
    ledger.close()
    rmSync(dir, { recursive: true })
  })
  const [choice] = plan(tasks, context, policy, start)
  let calls = 0
  const adapter = {
    ledger,
    now: () => start - min,
    read: async () => tasks[0],
    claim: async () => {
      calls++
      throw Error('disconnect')
    },
  }
  assert.equal((await respond(choice, 'auto', adapter)).state, 'consent')
  const allowed = { ...adapter, authorized: () => true }
  assert.equal((await respond(choice, 'auto', allowed)).state, 'unknown')
  assert.equal((await respond(choice, 'auto', allowed)).state, 'unknown')
  assert.equal(calls, 1)
  assert.equal(ledger.busy(start, start + 90 * min).length, 1)
})

test('visible blocked descendants still count, recovery allows later work', () => {
  const group = [
    task('a'),
    task('b', { recovery: 3 }),
    task('c', { focus: 9, minutes: 5 }),
    task('blocked', { eligible: false, depends: ['b'] }),
  ]
  const p = plan(group, context, policy, start)
  assert.equal(p[0].task.id, 'b')
  assert.ok(p.some((x) => x.task.id === 'c'))
})
test('declining ends a suggestion before an automatic claim can race it', async () => {
  const [p] = plan(tasks, context, policy, start)
  const controller = {
    authorized: () => true,
    read: () => {
      throw Error('unexpected read')
    },
  }
  await respond(p, 'decline', controller)
  assert.equal((await respond(p, 'auto', controller)).state, 'decline')
})

test('a confirmed refusal can retry failed local cleanup without resubmitting', async () => {
  const { reconcile } = await import('./session.mjs')
  const [choice] = plan(tasks, context, policy, start)
  let attempts = 0,
    sent = 0
  const controller = {
    authorized: () => true,
    now: () => start - min,
    read: async () => tasks[0],
    ledger: {
      commit: () => ({ state: 'committed' }),
      cancel: () => {
        if (!attempts++) throw Error('disk')
        return { state: 'cancelled' }
      },
    },
    claim: async () => {
      sent++
      return 'refused'
    },
    lookup: async () => 'refused',
  }
  assert.equal((await respond(choice, 'auto', controller)).state, 'cleanup')
  assert.equal((await reconcile(choice, controller)).state, 'replan')
  assert.equal(sent, 1)
  assert.equal(attempts, 2)
})
