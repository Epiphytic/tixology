import { generateKeyPairSync } from 'node:crypto'
import { mkdtempSync, realpathSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { setTimeout as pause } from 'node:timers/promises'
import { listen, request } from './daemon.mjs'

const home = realpathSync(mkdtempSync(join(tmpdir(), 'hid-')))
const devices = new Map(),
  keys = []
for (let i = 0; i < 3; i++) {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519')
  keys.push(privateKey)
  devices.set(String(i), {
    publicKey,
    binding: 'private/' + i,
    authorized: () => true,
    consent: () => true,
    perform: (r) => ({ version: r.params.expected_version + 1 }),
  })
}
let daemon
try {
  daemon = await listen(home, devices)
  const cpu = process.cpuUsage()
  await pause(1000)
  const delta = process.cpuUsage(cpu)
  console.log(
    'idle CPU microseconds',
    delta.user + delta.system,
    'whole process RSS bytes',
    process.memoryUsage().rss,
  )
  const samples = []
  for (let i = 0; i < 300; i++) {
    const start = performance.now()
    const r = await request(home, String(i % 3), keys[i % 3], {
      version: 1,
      operation_id: 'op-' + i,
      method: 'update',
      params: {
        task: 'a',
        title: 'Fixture',
        expected_version: 1 + Math.floor(i / 3),
      },
    })
    if (r.result?.kind !== 'accepted') throw Error('Expected receipt')
    samples.push(performance.now() - start)
  }
  samples.sort((a, b) => a - b)
  console.log(
    '300 signed updates over three mounts, median ms',
    ((samples[149] + samples[150]) / 2).toFixed(2),
    'p95 ms',
    samples[284].toFixed(2),
  )
} finally {
  await daemon?.close()
  rmSync(home, { recursive: true })
}
