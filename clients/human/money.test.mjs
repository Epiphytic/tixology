import { test } from 'node:test'
import assert from 'node:assert/strict'
import { Budget } from './money.mjs'
const buy = {
  currency: 'CAD',
  minor: 200000,
  at: 20,
  forecast: { minor: 300000, currency: 'CAD', at: 30 },
}
test('outlays never borrow forecast income or net future returns', () => {
  const b = new Budget({ CAD: 100000 })
  assert.equal(b.check(buy).reason, 'insufficient')
  assert.equal(b.check({ currency: 'CAD', minor: 100000, at: 20 }).fits, true)
  assert.equal(b.check({ ...buy, minor: 0 }).fits, true)
  b.entry({
    id: 'refund',
    kind: 'refund',
    currency: 'CAD',
    minor: 100000,
    at: 10,
    settled: false,
  })
  assert.equal(b.check(buy).fits, false)
  b.entry({
    id: 'refund',
    kind: 'refund',
    currency: 'CAD',
    minor: 100000,
    at: 10,
    settled: true,
  })
  assert.equal(b.check(buy).fits, true)
  assert.equal(b.check({ ...buy, at: 9 }).fits, false)
  assert.equal(JSON.stringify(b), '{}')
})
test('shared bills deduplicate by commitment and missing currency evidence fails closed', () => {
  const b = new Budget({ CAD: 3000, USD: 0 })
  const rent = {
    id: 'bills',
    kind: 'commitment',
    currency: 'CAD',
    minor: 1000,
    at: 5,
    interval: 10,
    count: 3,
  }
  b.entry(rent)
  b.entry(rent)
  assert.throws(() => b.entry({ ...rent, minor: 999 }))
  assert.equal(b.check({ ...buy, minor: 1, at: 1 }).reason, 'commitment')
  assert.equal(b.check({ ...buy, minor: 0 }).fits, true)
  assert.equal(b.check({ ...buy, currency: 'EUR' }).reason, 'currency')
  assert.equal(b.check({ ...buy, currency: 'USD', minor: 1 }).fits, false)
  assert.equal(b.check({ ...buy, minor: null }).reason, 'unknown')
  assert.equal(b.check({ ...buy, minor: 0, fee: 1 }).fits, false)
  assert.throws(() => b.entry({ ...rent, count: 1000000 }))
})

test('private ledger excludes later bills before ranking a paid task', async () => {
  const { rank } = await import('./rank.mjs')
  const b = new Budget({ CAD: 200000 })
  b.entry({
    id: 'bill',
    kind: 'commitment',
    currency: 'CAD',
    minor: 100,
    at: 25,
  })
  const task = {
    project: 'home',
    id: 'parts',
    minutes: 5,
    eligible: true,
    cost: buy,
    priority: 255,
  }
  const result = rank(
    [task],
    { minutes: 15, capMinor: 200000, currency: 'CAD' },
    { home: { weight: 1, remaining: 15 } },
    10,
    b,
  )
  assert.equal(result.selected.length, 0)
  assert.equal(result.deferred[0].reason, 'commitment')
})

test('positive costs require a ledger and a sequence cannot overspend it', async () => {
  const { plan } = await import('./session.mjs')
  const b = new Budget({ CAD: 1000 })
  const tasks = ['a', 'b'].map((id) => ({
    id,
    project: 'home',
    version: 1,
    priority: 255,
    eligible: true,
    minutes: 10,
    cost: { currency: 'CAD', minor: 800, fee: 10 },
  }))
  const capacity = { minutes: 45, focus: 8, capMinor: 2000, currency: 'CAD' }
  const policy = { home: { weight: 1, remaining: 60 } }
  assert.equal(plan(tasks, capacity, policy, 100).length, 0)
  assert.equal(plan(tasks, capacity, policy, 100, { budget: b }).length, 1)
  assert.equal(plan(tasks, capacity, policy, 100, { budget: b }).length, 1)
  assert.equal(
    plan(tasks, { ...capacity, capMinor: 800 }, policy, 100, { budget: b })
      .length,
    0,
  )
})
