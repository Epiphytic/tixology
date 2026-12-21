// Disposable local qualification. Only the fixture operator can stage effects.
// MCP data is never interpreted as a command or a source of consent.
import { generateKeyPairSync, randomUUID } from 'node:crypto'
import { mkdtempSync, realpathSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { listen, request } from './daemon.mjs'
import { adapter } from './harness.mjs'
import { workspace } from './planner.mjs'
import { web } from './web.mjs'

export async function demo() {
  const home = realpathSync(mkdtempSync(join(tmpdir(), 'tix-demo-')))
  const state = workspace()
  const devices = new Map()
  function endpoint(name, conversational) {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519')
    const staged = new Map()
    const authorized = () => devices.has(name) && state.authorized()
    devices.set(name, {
      publicKey,
      binding: 'disposable/' + name,
      authorized,
      consent: (r) => staged.get(r.operation_id)?.intent === JSON.stringify(r),
      observe: async () => ({
        items: [await state.call({ method: 'snapshot' })],
      }),
      perform: async (r) => {
        const pending = staged.get(r.operation_id)
        if (!pending) return { error: 'forbidden' }
        pending.result = await state.call(pending.action)
        return { notice: pending.result.notice }
      },
      reconcile: () => null,
    })
    const send = (r) => request(home, name, privateKey, r)
    const invoke = adapter(send)
    return {
      authorized,
      call: async (action) => {
        const operation_id = randomUUID()
        const read = action.method === 'snapshot'
        const method = read
          ? 'sync'
          : action.method === 'capture'
            ? 'capture'
            : action.method === 'start'
              ? 'claim'
              : 'update'
        const params = read
          ? {}
          : method === 'capture'
            ? { title: action.title }
            : {
                task: action.id ?? 'local',
                expected_version: action.version ?? 1,
                ...(method === 'update' ? { title: action.method } : {}),
              }
        const frame = { version: 1, operation_id, method, params }
        // This is a local human action on synthetic state only. The exact command
        // stays outside the protocol and is consumed only for this operation ID.
        const pending = {
          action: structuredClone(action),
          intent: JSON.stringify(frame),
        }
        if (!read) staged.set(operation_id, pending)
        try {
          const reply = conversational
            ? JSON.parse(
                (
                  await invoke({
                    jsonrpc: '2.0',
                    id: 1,
                    method: 'tools/call',
                    params: { name: 'tix_hid', arguments: frame },
                  })
                ).result.content[0].text,
              )
            : await send(frame)
          if (reply.error) throw Error('Fixture unavailable')
          return read ? reply.result.data.items[0] : pending.result
        } finally {
          staged.delete(operation_id)
        }
      },
    }
  }
  const browser = endpoint('browser', false)
  const chat = endpoint('conversation', true).call
  let service
  try {
    service = await listen(home, devices)
  } catch (e) {
    rmSync(home, { recursive: true })
    throw e
  }
  const revoke = () => devices.clear()
  return {
    browser,
    chat,
    revoke,
    async close() {
      revoke()
      await service.close()
      state.close()
      rmSync(home, { recursive: true })
    },
  }
}
if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  const d = await demo()
  const site = await web(d.browser)
  console.log('Disposable planner', site.origin)
  const pair = () => console.log('Single-use pairing code', site.pair())
  pair()
  process.on('SIGUSR1', pair)
  const stop = async () => {
    await site.close()
    await d.close()
  }
  process.once('SIGINT', stop)
  process.once('SIGTERM', stop)
}
