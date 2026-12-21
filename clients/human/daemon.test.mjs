import { test } from 'node:test'
import assert from 'node:assert/strict'
import { generateKeyPairSync } from 'node:crypto'
import { mkdtempSync, realpathSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { listen, request } from './daemon.mjs'

function setup(t) {
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'hid-')))
  t.after(() => rmSync(home, { recursive: true }))
  const { privateKey, publicKey } = generateKeyPairSync('ed25519')
  const receipts = new Map()
  const user = {
    publicKey,
    binding: 'alice/one',
    consent: () => true,
    authorized: () => true,
    perform: (r) => {
      receipts.set(r.operation_id, { done: true })
      throw Error('lost acknowledgement')
    },
    observe: () => ({ items: [] }),
    reconcile: (r) => receipts.get(r.operation_id),
  }
  const devices = new Map([['phone', user]])
  return {
    home,
    devices,
    user,
    call: (r) => request(home, 'phone', privateKey, r),
    receipts,
  }
}
test('restart after claim, edit and notification preserves one receipt per action', async (t) => {
  const { home, devices, user, call, receipts } = setup(t)
  let count = 0
  const send = user.perform
  user.perform = (r) => {
    count++
    return send(r)
  }
  const requests = [
    ['claim', { task: 'a', expected_version: 1 }],
    ['update', { task: 'b', expected_version: 2, title: 'new' }],
    ['decision_request', { task: 'a', prompt: 'please approve' }],
  ].map(([method, params]) => ({
    method,
    version: 1,
    operation_id: method,
    params,
  }))
  let daemon = await listen(home, devices)
  try {
    for (const r of requests)
      assert.equal((await call(r)).error.code, 'outcome_unknown')
    assert.equal(daemon.health().pending, 3)
    assert.equal(JSON.stringify(daemon.health()).includes('alice'), false)
    await daemon.close()
    daemon = await listen(home, devices)
    for (const r of requests) {
      assert.equal((await call(r)).result.kind, 'accepted')
      assert.equal((await call(r)).result.data.done, true)
    }
    assert.equal(daemon.health().pending, 0)
    assert.equal(count, 3)
    assert.equal(receipts.size, 3)
    user.authorized = () => false
    assert.equal((await call(requests[0])).error.code, 'forbidden')
    devices.delete('phone')
    assert.equal((await call(requests[0])).error.code, 'unauthenticated')
  } finally {
    await daemon.close()
  }
})
test('isolate device identity, refuse a second writer and cap sync', async (t) => {
  const { home, devices, call, user } = setup(t)
  const daemon = await listen(home, devices)
  try {
    const frame = { method: 'sync', operation_id: 's', version: 1, params: {} }
    await assert.rejects(listen(home, devices))
    const wrong = generateKeyPairSync('ed25519')
    assert.equal(
      (await request(home, 'phone', wrong.privateKey, frame)).error.code,
      'unauthenticated',
    )
    assert.deepEqual((await call(frame)).result.data, { items: [] })
    user.observe = () => ({ items: Array(257).fill({}) })
    assert.equal((await call(frame)).error.code, 'unavailable')
    await assert.rejects(
      call({ ...frame, params: { cursor: 'a'.repeat(40000) } }),
    )
  } finally {
    await daemon.close()
  }
})

test('abrupt process exit leaves a pending claim and a recoverable socket', async (t) => {
  const { spawn } = await import('node:child_process')
  const { once } = await import('node:events')
  const { home, devices, user, call } = setup(t)
  const module = new URL('./daemon.mjs', import.meta.url).href
  const pem = user.publicKey.export({ format: 'pem', type: 'spki' })
  const child = spawn(
    process.execPath,
    [
      '--input-type=module',
      '-e',
      `
 import {listen} from ${JSON.stringify(module)}
 import {createPublicKey} from 'node:crypto'
 await listen(${JSON.stringify(home)},new Map([['phone',{
 publicKey:createPublicKey(${JSON.stringify(pem)}),binding:'alice/one',consent:()=>true,
 authorized:()=>true,perform:()=>process.exit(27)
 }]]))
 console.log('ready')`,
    ],
    { stdio: ['ignore', 'pipe', 'inherit'] },
  )
  t.after(() => {
    if (child.exitCode === null) child.kill()
  })
  const exit = once(child, 'exit')
  await once(child.stdout, 'data')
  const req = {
    method: 'claim',
    params: { task: 'a', expected_version: 1 },
    operation_id: 'lost',
    version: 1,
  }
  await assert.rejects(call(req))
  assert.equal((await exit)[0], 27)
  const daemon = await listen(home, devices)
  try {
    assert.equal(daemon.health().pending, 1)
    user.reconcile = () => ({ applied: true })
    assert.equal((await call(req)).result.data.applied, true)
    assert.equal(daemon.health().pending, 0)
  } finally {
    await daemon.close()
  }
})

test('settled operations do not consume the pending limit or permit replay', async (t) => {
  const { DatabaseSync } = await import('node:sqlite')
  const { home, devices, user, call } = setup(t)
  const first = await listen(home, devices)
  await first.close()
  const db = new DatabaseSync(join(home, 'operations.sqlite'))
  db.exec(
    "WITH RECURSIVE s(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM s WHERE i<10000) INSERT INTO effects SELECT i,'x','{}' FROM s",
  )
  db.close()
  const daemon = await listen(home, devices)
  try {
    user.perform = () => ({ ok: true })
    const req = {
      method: 'claim',
      params: { task: 'a', expected_version: 1 },
      operation_id: 'new',
      version: 1,
    }
    assert.equal((await call(req)).result.kind, 'accepted')
  } finally {
    await daemon.close()
  }
})
