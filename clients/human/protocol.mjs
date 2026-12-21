import { createHash } from 'node:crypto'
const id = (x) => typeof x === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(x)
const text = (max) => (x) =>
  typeof x === 'string' &&
  x.trim() &&
  x.isWellFormed() &&
  Buffer.byteLength(x) <= max &&
  !/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/.test(x)
const title = text(512),
  body = text(8192),
  expected_version = (x) => Number.isSafeInteger(x) && x > 0
const cursor = (x) => typeof x === 'string' && /^[!-~]{1,512}$/.test(x)
const schemas = {
  capabilities: ['observation', {}],
  sync: ['observation', {}, { cursor }],
  availability: ['observation', {}],
  recommend: [
    'suggestion',
    {},
    { limit: (n) => Number.isInteger(n) && n > 0 && n <= 50 },
  ],
  checkin: ['suggestion', { text: body }],
  scope: ['observation', { task: id }],
  notifications: ['observation', {}, { cursor }],
  capture: ['accepted', { title }, { text: body }],
  claim: ['accepted', { task: id, expected_version }],
  update: ['accepted', { task: id, expected_version, title }],
  delegate: [
    'accepted',
    {
      task: id,
      recipient: (x) => typeof x === 'string' && /^[a-f0-9]{64}$/.test(x),
      grant: id,
    },
  ],
  decision_request: ['accepted', { task: id, prompt: body }],
  confirm_checkin: ['accepted', { preview: id }],
}
const object = (v) => v !== null && typeof v === 'object' && !Array.isArray(v)
const bounded = (v) =>
  object(v) && Buffer.byteLength(JSON.stringify(v)) <= 24576

const live = new WeakMap()
export async function dispatch(input, controller) {
  const operation_id = id(input?.operation_id) ? input.operation_id : null
  const reply = { version: 1, operation_id }
  const fail = (code) => ({ ...reply, error: { code } })
  let uncertain = false
  try {
    if (
      !operation_id ||
      !Number.isSafeInteger(input.version) ||
      typeof input.method !== 'string' ||
      input.version < 0 ||
      Object.keys(input).length !== 4 ||
      Buffer.byteLength(JSON.stringify(input)) > 32768
    )
      return fail('invalid_request')
    if (input.version !== 1) return fail('unsupported_version')
    const { method, params } = input
    if (!Object.hasOwn(schemas, method)) return fail('unsupported_method')
    if (!object(params)) return fail('invalid_request')
    const [kind, required, optional = {}] = schemas[method]
    const typed = {}
    for (const [name, test] of Object.entries({ ...required, ...optional })) {
      if (!Object.hasOwn(params, name) && Object.hasOwn(optional, name))
        continue
      if (!test(params[name])) return fail('invalid_request')
      typed[name] = params[name]
    }
    if (Object.keys(typed).length !== Object.keys(params).length)
      return fail('invalid_request')
    const request = Object.freeze({
      ...reply,
      method,
      params: Object.freeze(typed),
    })
    if (!controller?.binding || typeof controller.binding !== 'string')
      return fail('unauthenticated')
    const { binding, journal } = controller
    if ((await controller.authorized(request)) !== true)
      return fail('forbidden')
    const methods = Object.keys(schemas).filter(
      (name) => !controller.methods || controller.methods.includes(name),
    )
    if (!methods.includes(method)) return fail('unsupported_method')
    const result = (data) => ({ ...reply, result: { kind, data } })
    if (kind !== 'accepted') {
      const data =
        method === 'capabilities'
          ? { methods }
          : await controller.observe(request)
      return bounded(data) ? result(data) : fail('unavailable')
    }
    const key = JSON.stringify([binding, operation_id])
    const intent = createHash('sha256')
      .update('tix-hid-intent-v1\0')
      .update(
        JSON.stringify({
          method,
          params: Object.fromEntries(
            Object.keys(typed)
              .sort()
              .map((name) => [name, typed[name]]),
          ),
        }),
      )
      .digest('hex')
    const existing = journal.lookup(key)
    if (existing && existing.intent !== intent) return fail('conflict')
    const settled = (data) =>
      data.error ? fail(data.error) : result(structuredClone(data))
    if (existing?.data) return settled(existing.data)
    if (!live.has(journal)) live.set(journal, new Set())
    const inflight = live.get(journal)
    if (inflight.has(key)) return fail('outcome_unknown')
    inflight.add(key)
    try {
      if (!existing) {
        if (!journal.reserve(key, intent)) return fail('unavailable')
        let allowed = false
        try {
          if (controller.consent(request, intent, binding, key) === true) {
            journal.start?.()
            allowed = true
          }
        } finally {
          if (!allowed) journal.release(key, intent)
        }
        if (!allowed) return fail('consent_required')
      }
      uncertain = true
      const data = existing
        ? await controller.reconcile(request)
        : await controller.perform(request)
      if (
        !bounded(data) ||
        (Object.hasOwn(data, 'error') &&
          !['conflict', 'invalid_request', 'forbidden'].includes(data.error))
      )
        return fail('outcome_unknown')
      journal.finish(key, intent, structuredClone(data))
      return settled(data)
    } finally {
      inflight.delete(key)
    }
  } catch {
    return fail(uncertain ? 'outcome_unknown' : 'unavailable')
  }
}
