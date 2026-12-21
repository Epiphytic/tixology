// Local controller for one unlocked profile. No listener is created on import.
import { randomBytes, sign, verify } from 'node:crypto'
import { createServer, createConnection } from 'node:net'
import { DatabaseSync } from 'node:sqlite'
import { chmodSync, lstatSync, realpathSync, unlinkSync } from 'node:fs'
import { join } from 'node:path'
import { dispatch } from './protocol.mjs'

const max = 32768
function privatePath(home) {
  const stat = lstatSync(home)
  if (
    !stat.isDirectory() ||
    realpathSync(home) !== home ||
    stat.uid !== process.getuid() ||
    stat.mode & 0o077
  )
    throw Error('Private directory required')
  const path = join(home, 'hid.sock')
  if (Buffer.byteLength(path) > 100) throw Error('Use a shorter private path')
  return path
}
function openJournal(home) {
  const path = join(home, 'operations.sqlite')
  try {
    const s = lstatSync(path)
    if (!s.isFile() || s.nlink !== 1 || s.uid !== process.getuid())
      throw Error('Unsafe database')
  } catch (e) {
    if (e.code !== 'ENOENT') throw e
  }
  const db = new DatabaseSync(path)
  try {
    chmodSync(path, 0o600)
    db.exec('PRAGMA locking_mode=EXCLUSIVE; BEGIN EXCLUSIVE; COMMIT')
    const version = db.prepare('PRAGMA user_version').get().user_version
    if (version > 1) throw Error('Unsupported journal version')
    db.exec(
      'CREATE TABLE IF NOT EXISTS effects(k TEXT PRIMARY KEY,intent TEXT NOT NULL,data TEXT);PRAGMA user_version=1',
    )
    db.exec(
      'CREATE INDEX IF NOT EXISTS pending ON effects(k) WHERE data IS NULL',
    )
    const lookup = db.prepare('SELECT intent,data FROM effects WHERE k=?')
    const insert = db.prepare(
      'INSERT OR IGNORE INTO effects(k,intent) SELECT ?,? WHERE (SELECT count(*) FROM effects WHERE data IS NULL)<10000',
    )
    const finish = db.prepare(
      'UPDATE effects SET data=? WHERE k=? AND intent=? AND data IS NULL',
    )
    return {
      lookup: (k) => {
        const row = lookup.get(k)
        return (
          row && { intent: row.intent, data: row.data && JSON.parse(row.data) }
        )
      },
      reserve: (k, intent) => {
        db.exec('BEGIN IMMEDIATE')
        try {
          if (insert.run(k, intent).changes === 1) return true
          db.exec('ROLLBACK')
          return false
        } catch (e) {
          db.exec('ROLLBACK')
          throw e
        }
      },
      release: () => db.exec('ROLLBACK'),
      start: () => db.exec('COMMIT'),
      finish: (k, intent, data) => {
        if (finish.run(JSON.stringify(data), k, intent).changes !== 1)
          throw Error('Unsettled operation')
      },
      pending: () =>
        db.prepare('SELECT count(*) AS n FROM effects WHERE data IS NULL').get()
          .n,
      close: () => db.close(),
    }
  } catch (e) {
    db.close()
    throw e
  }
}

function send(socket, object) {
  const payload = Buffer.from(JSON.stringify(object))
  if (payload.length > max + 1024) throw Error('Oversized message')
  const size = Buffer.alloc(4)
  size.writeUInt32BE(payload.length)
  socket.write(Buffer.concat([size, payload]))
}
function receive(socket) {
  return new Promise((resolve, reject) => {
    let bytes = Buffer.alloc(0)
    const fail = () => {
      clear()
      reject(Error('Disconnected'))
    }
    const clear = () => {
      socket.off('data', read)
      socket.off('close', fail)
      socket.off('error', fail)
    }
    function read(chunk) {
      bytes = Buffer.concat([bytes, chunk])
      if (bytes.length < 4) return
      const length = bytes.readUInt32BE(0)
      if (length > max + 1024 || bytes.length > length + 4) return fail()
      if (bytes.length === length + 4) {
        clear()
        try {
          resolve(
            JSON.parse(
              new TextDecoder('utf-8', { fatal: true }).decode(
                bytes.subarray(4),
              ),
            ),
          )
        } catch {
          fail()
        }
      }
    }
    socket.on('data', read).once('error', fail).once('close', fail)
  })
}
function proof(nonce, device, frame) {
  return Buffer.from(JSON.stringify(['tix-hid-local-v1', nonce, device, frame]))
}
function configure(socket) {
  socket.on('error', () => socket.destroy())
  const deadline = setTimeout(() => socket.destroy(), 5000)
  socket.once('close', () => clearTimeout(deadline))
  return socket
}
export async function request(home, device, privateKey, frame) {
  if (Buffer.byteLength(JSON.stringify(frame)) > max)
    throw Error('Oversized request')
  const socket = configure(createConnection(privatePath(home)))
  try {
    const { nonce } = await receive(socket).catch(() => {
      throw Object.assign(Error('Unavailable'), { code: 'ECONNREFUSED' })
    })
    if (typeof nonce !== 'string' || !/^[a-f0-9]{64}$/.test(nonce))
      throw Error('Missing challenge')
    const signature = sign(
      null,
      proof(nonce, device, frame),
      privateKey,
    ).toString('base64')
    send(socket, { device, frame, signature })
    return await receive(socket)
  } finally {
    socket.destroy()
  }
}

// The journal remains exclusively locked across socket probing and binding.
async function clearStale(path) {
  let prior
  try {
    prior = lstatSync(path)
  } catch (e) {
    if (e.code === 'ENOENT') return
    throw e
  }
  if (!prior.isSocket() || prior.uid !== process.getuid())
    throw Error('Unexpected socket path')
  const refused = await new Promise((resolve) => {
    const probe = createConnection(path)
    const finish = (ok) => {
      probe.destroy()
      resolve(ok)
    }
    probe.setTimeout(1000, () => finish(false))
    probe.once('connect', () => finish(false))
    probe.once('error', (error) => finish(error.code === 'ECONNREFUSED'))
  })
  const now = lstatSync(path)
  if (!refused || now.dev !== prior.dev || now.ino !== prior.ino)
    throw Error('Socket in use')
  unlinkSync(path)
}
export async function listen(home, devices) {
  const path = privatePath(home)
  const journal = openJournal(home)
  const sockets = new Set(),
    jobs = new Set()
  let stopping = false
  const deny = {
    version: 1,
    operation_id: null,
    error: { code: 'unauthenticated' },
  }
  async function handle(socket) {
    const nonce = randomBytes(32).toString('hex')
    send(socket, { nonce })
    const { device, frame, signature } = await receive(socket)
    const user = devices.get(device)
    if (
      !user ||
      user.publicKey?.asymmetricKeyType !== 'ed25519' ||
      typeof signature !== 'string' ||
      !verify(
        null,
        proof(nonce, device, frame),
        user.publicKey,
        Buffer.from(signature, 'base64'),
      )
    )
      return deny
    const current = () => !stopping && devices.get(device) === user
    const controller = {
      binding: user.binding,
      methods: user.methods,
      journal,
      authorized: async (r) =>
        current() && (await user.authorized(r)) === true && current(),
      consent: (...args) => current() && user.consent(...args),
      perform: (r) => (current() ? user.perform(r) : null),
      reconcile: (r) => (current() ? user.reconcile(r) : null),
      observe: async (r) => {
        const data = await user.observe(r)
        if (
          r.method === 'sync' &&
          (!Array.isArray(data?.items) || data.items.length > 256)
        )
          throw Error('Sync bounds')
        return data
      },
    }
    const result = await dispatch(frame, controller)
    return current() ? result : deny
  }
  const server = createServer((socket) => {
    if (sockets.size >= 16 || jobs.size >= 16 || stopping)
      return socket.destroy()
    sockets.add(configure(socket))
    socket.once('close', () => sockets.delete(socket))
    const job = handle(socket)
      .then((reply) => {
        if (!socket.destroyed) {
          send(socket, reply)
          socket.end()
        }
      })
      .catch(() => socket.destroy())
      .finally(() => jobs.delete(job))
    jobs.add(job)
  })
  try {
    await clearStale(path)
    await new Promise((resolve, reject) => {
      server.once('error', reject)
      server.listen(path, resolve)
    })
    chmodSync(path, 0o600)
  } catch (e) {
    if (server.listening) server.close()
    journal.close()
    throw e
  }
  return {
    health: () => ({ pending: journal.pending(), active: jobs.size }),
    close: async () => {
      if (stopping) return
      stopping = true
      const closed = new Promise((resolve) => server.close(resolve))
      for (const socket of sockets) socket.destroy()
      await Promise.allSettled([...jobs, closed])
      journal.close()
    },
  }
}
