import { createServer } from 'node:http'
import { readFile } from 'node:fs/promises'
import { randomBytes } from 'node:crypto'
import { once } from 'node:events'

const files = new Map([
  ['/', ['index.html', 'text/html']],
  ['/app.mjs', ['app.mjs', 'text/javascript']],
  ['/style.css', ['style.css', 'text/css']],
])
const token = () => randomBytes(24).toString('base64url')
// Mount one trusted HID controller per loopback origin.
export async function web(controller) {
  const sessions = new Map(),
    codes = new Map()
  let origin
  const server = createServer(
    { requestTimeout: 5000, headersTimeout: 5000 },
    async (req, res) => {
      const reply = (status, data = {}, type = 'application/json') => {
        res.writeHead(status, {
          'content-type': type + '; charset=utf-8',
          'cache-control': 'no-store',
          'content-security-policy':
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
          'cross-origin-resource-policy': 'same-origin',
          'referrer-policy': 'no-referrer',
          'x-content-type-options': 'nosniff',
        })
        res.end(Buffer.isBuffer(data) ? data : JSON.stringify(data))
      }
      try {
        if ('http://' + req.headers.host !== origin) return reply(403)
        if (req.method === 'GET' && files.has(req.url)) {
          const [file, type] = files.get(req.url)
          return reply(
            200,
            await readFile(new URL('./web/' + file, import.meta.url)),
            type,
          )
        }
        if (
          req.url !== '/api' ||
          req.method !== 'POST' ||
          req.headers.origin !== origin ||
          req.headers['content-type'] !== 'application/json' ||
          (req.headers['sec-fetch-site'] &&
            req.headers['sec-fetch-site'] !== 'same-origin')
        )
          return reply(403)
        let size = 0,
          parts = []
        for await (const part of req) {
          size += part.length
          if (size > 32768) return reply(413)
          parts.push(part)
        }
        const frame = JSON.parse(Buffer.concat(parts))
        const now = Date.now()
        for (const map of [codes, sessions])
          for (const [k, expiry] of map) if (expiry <= now) map.delete(k)
        if (frame.method === 'pair') {
          if (
            !codes.has(frame.code) ||
            (await controller.authorized()) !== true ||
            sessions.size >= 16 ||
            codes.get(frame.code) <= Date.now() ||
            !codes.delete(frame.code)
          )
            return reply(403)
          const session = token()
          sessions.set(session, now + 1800000)
          return reply(200, { session })
        }
        const key = req.headers['x-hid-session']
        if (!sessions.has(key)) return reply(403)
        if (frame.method === 'logout') {
          sessions.delete(key)
          return reply(200)
        }
        const allowed = async () =>
          (await controller.authorized()) === true &&
          sessions.get(key) > Date.now()
        if (!(await allowed())) {
          sessions.delete(key)
          return reply(403)
        }
        const result = await controller.call(frame)
        if (!(await allowed())) {
          sessions.delete(key)
          return reply(403)
        }
        return reply(200, result)
      } catch {
        return reply(503)
      }
    },
  )
  server.maxConnections = 32
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  origin = 'http://127.0.0.1:' + server.address().port
  return {
    origin,
    pair() {
      if (codes.size >= 16) codes.delete(codes.keys().next().value)
      const code = token()
      codes.set(code, Date.now() + 120000)
      return code
    },
    close() {
      sessions.clear()
      codes.clear()
      server.closeAllConnections()
      return new Promise((resolve) => server.close(resolve))
    },
  }
}
