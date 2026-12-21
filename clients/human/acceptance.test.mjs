import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, realpathSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Overlay } from './links.mjs'
import { Offers } from './offers.mjs'
import { TimeBudget } from './time.mjs'
import { award, recover } from './award.mjs'
import { Feedback } from './feedback.mjs'
import { Budget } from './money.mjs'
import { rank } from './rank.mjs'

test('private conditions, affordability, withdrawal and uncertain awards stay independent', async (t) => {
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'household-')))
  const clock = () => 1
  const task = {
    origin: 'https://family.test',
    project: 'family',
    id: 'visit',
    version: 2,
    eligible: true,
    minutes: 30,
  }
  const payment = {
    origin: 'https://personal.test',
    project: 'unshared',
    id: 'visit',
    title: 'PRIVATE',
    priority: 255,
  }
  const overlay = new Overlay()
  overlay.add(task, payment)
  const ledgerA = new TimeBudget(join(home, 'a'), clock)
  const ledgerB = new TimeBudget(join(home, 'b'), clock)
  t.after(() => {
    ledgerA.close()
    ledgerB.close()
    rmSync(home, { recursive: true })
  })
  let approved = false,
    winner,
    online = true
  const traffic = []
  const service = {
    async claim(input) {
      traffic.push(input)
      if (!approved || winner || input.task.version !== task.version)
        return 'refused'
      winner = input.operation
      throw Error('reply lost')
    },
    async lookup({ operation }) {
      return online && operation === winner ? 'claimed' : 'unknown'
    },
  }
  const user = (ledger) => ({
    ledger,
    offers: new Offers(clock),
    approved: () => approved,
    authorized: () => true,
    service,
  })
  const a = user(ledgerA),
    b = user(ledgerB)
  const propose = (u) =>
    u.offers.confirm(
      u.offers.preview(task, {
        start: 100,
        end: 200,
        expected: 170,
        expires: 80,
        reason: 'PRIVATE',
      }),
      () => true,
    )
  const offerA = propose(a),
    offerB = propose(b)
  const finance = new Budget({ CAD: 0 })
  const feedback = new Feedback()
  feedback.record(task, { energy: 6, emotional: 3, minutes: 35, reward: 9 })
  const can = () => finance.check({ currency: 'CAD', minor: 100, at: 100 }).fits
  assert.equal(can(), false)
  assert.equal(overlay.inspect(task, [task]).state, 'unknown')
  assert.equal((await award(a, offerA)).state, 'consent')
  assert.equal(traffic.length, 0)
  finance.entry({
    id: 'PRIVATE',
    kind: 'income',
    minor: 100,
    currency: 'CAD',
    at: 2,
    settled: true,
  })
  const visible = overlay.inspect(task, [task, { ...payment, complete: true }])
  assert.equal(can() && visible.eligible, true)
  approved = true
  const results = await Promise.all([award(a, offerA), award(b, offerB)])
  assert.deepEqual(results.map((r) => r.state).sort(), ['refused', 'unknown'])
  online = false
  assert.equal((await recover(a, offerA.id)).state, 'unknown')
  a.authorized = () => false
  assert.equal((await recover(a, offerA.id)).state, 'forbidden')
  online = true
  a.authorized = () => true
  assert.equal((await recover(a, offerA.id)).state, 'claimed')
  assert.equal(ledgerA.busy(100, 200).length + ledgerB.busy(100, 200).length, 1)
  assert.equal(traffic.length, 2)
  // An offer shares the proposed window. The claim itself never needs the calendar.
  for (const request of traffic)
    assert.deepEqual(Object.keys(request).sort(), ['operation', 'task'])
  for (const text of [
    'PRIVATE',
    'unshared',
    'personal.test',
    'emotional',
    'CAD',
  ])
    assert.equal(
      JSON.stringify([traffic, offerA, offerB]).includes(text),
      false,
    )
  const old = { project: 'legacy', id: 'build', minutes: 10, eligible: true }
  assert.equal(
    rank([old], { minutes: 10 }, { legacy: { weight: 1, remaining: 10 } })
      .selected[0].task.id,
    'build',
  )
})
