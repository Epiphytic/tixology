import test from 'node:test'
import assert from 'node:assert/strict'
import { Overlay } from './links.mjs'

const purchase = { origin: 'https://me.test', project: 'home', id: 'same' }
const income = { origin: 'https://client.test', project: 'work', id: 'same' }
const privateTask = { ...purchase, id: 'secret' }
const row = (ref, complete = false, extra = {}) => ({
  ...ref,
  version: 1,
  complete,
  eligible: true,
  minutes: 20,
  priority: 13,
  ...extra,
})
const graph = [row(purchase), row(income)]
test('a private prerequisite never publishes across mounts', () => {
  const links = new Overlay()
  links.add(purchase, income)
  assert.equal(JSON.stringify(links), '{}')
  assert.equal(links.inspect(purchase, graph).state, 'unsatisfied')
  assert.equal(links.inspect(purchase, graph).eligible, false)
  const paid = [row(purchase), row(income, true)]
  assert.equal(links.inspect(purchase, paid).eligible, true)
  assert.equal(links.inspect(purchase, paid).enforcement, 'local')
  assert.throws(() => links.add(income, purchase))
  links.remove(purchase, income)
  assert.equal(links.inspect(purchase, graph).eligible, true)
})
test('shared link requests require both authorizations and matching qualified endpoints', async () => {
  const links = new Overlay()
  const writes = []
  const provider = {
    authorize: async (r) => r.project === 'home',
    submit: async (payload) => writes.push(payload),
  }
  links.add(purchase, income)
  await assert.rejects(links.share(purchase, income, provider))
  assert.deepEqual(writes, [])
  provider.authorize = async () => true
  await links.share(purchase, income, provider)
  assert.deepEqual(writes, [{ consumer: purchase, producer: income }])
  await assert.rejects(links.share(purchase, privateTask, provider))
})
test('loss of visibility, staleness and access denial never unblock a consumer', () => {
  const links = new Overlay()
  links.add(purchase, income)
  for (const rows of [
    [row(purchase)],
    ...['stale', 'offline', 'revoked'].map((flag) => [
      row(purchase),
      row(income, true, { [flag]: true }),
    ]),
  ]) {
    const view = links.inspect(purchase, rows)
    assert.equal(view.state, 'unknown')
    assert.equal(view.eligible, false)
  }
})

test('two observers get fresh deadlines without private topology or score hints', () => {
  const o = new Overlay()
  o.add(purchase, income)
  const shared = row(purchase, false, { hard: 7200000 })
  const hidden = row(income, false, { priority: 255, title: 'CONFIDENTIAL' })
  const project = (...rows) => o.schedule(purchase, rows, [[0, 7200000]], 0)
  const a = project(shared, hidden)
  assert.equal(a.state, 'unsatisfied')
  const b = project(shared)
  assert.equal(b.state, 'unknown')
  assert.equal(b.eligible, false)
  assert.equal(b.latest, null)
  assert.equal(b.score, null)
  for (const word of ['client.test', 'CONFIDENTIAL', '255', 'work'])
    assert.equal(JSON.stringify(b).includes(word), false)
  assert.deepEqual(project(shared, { ...hidden, revoked: true }), b)
  assert.equal(project(shared, { ...hidden, complete: true }).latest, 6000000)
  assert.equal(
    project({ ...shared, hard: 6000000 }, { ...hidden, complete: true }).latest,
    4800000,
  )
  assert.equal(
    project({ ...shared, links: [income] }, { ...hidden, links: [purchase] })
      .state,
    'unknown',
  )
})
