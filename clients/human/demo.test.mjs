import test from 'node:test'
import assert from 'node:assert/strict'
import { demo } from './demo.mjs'

test('conversation and browser share signed fixture state across two device keys', async (t) => {
  const d = await demo()
  t.after(() => d.close())
  const browser = d.browser.call
  const conversation = d.chat
  await conversation({
    method: 'capture',
    title: 'Check downspout',
    op: 'a',
    project: 'home',
  })
  const { outcomes } = await browser({ method: 'snapshot' })
  assert.equal(outcomes[0].title, 'Check downspout')
  await browser({
    method: 'scope',
    id: outcomes[0].id,
    version: 1,
    project: 'home',
  })
  const { choices } = await conversation({ method: 'snapshot' })
  await browser({ method: 'start', ...choices[0].ref })
  const { reservations } = await conversation({ method: 'snapshot' })
  const slot = reservations.find((r) => !r.protected)
  await conversation({ method: 'complete', id: slot.id, version: slot.version })
  const result = await browser({
    method: 'decide',
    choice: 'approve',
    id: 'proof',
    version: 1,
  })
  assert.equal(result.released, 1)
  assert.equal((await conversation({ method: 'snapshot' })).released, 1)
  d.revoke()
  await assert.rejects(conversation({ method: 'snapshot' }))
  assert.equal(await d.browser.authorized(), false)
})
