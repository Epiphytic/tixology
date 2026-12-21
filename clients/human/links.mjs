import { latestStarts } from './urgency.mjs'
function identity({ origin, project, id }) {
  if (
    typeof origin !== 'string' ||
    !origin.startsWith('https://') ||
    new URL(origin).origin !== origin ||
    ![project, id].every(
      (x) => typeof x === 'string' && /^[a-zA-Z0-9_-]{1,128}$/.test(x),
    )
  )
    throw Error('Invalid qualified task')
  return JSON.stringify([origin, project, id])
}
function ref(key) {
  const [origin, project, id] = JSON.parse(key)
  return { origin, project, id }
}
function closure(key, edges) {
  const seen = new Set([key])
  for (const id of seen) for (const next of edges.get(id) ?? []) seen.add(next)
  return seen
}
const visible = (t) => t && !t.stale && !t.offline && !t.revoked && !t.unknown
function index(rows) {
  const map = new Map()
  for (const row of rows) {
    const key = identity(row)
    if (map.has(key)) throw Error('Ambiguous projection')
    map.set(key, row)
  }
  return map
}
export class Overlay {
  #edges = new Map()
  add(consumer, producer) {
    const a = identity(consumer),
      b = identity(producer)
    if (closure(b, this.#edges).has(a)) throw Error('Dependency cycle')
    if (!this.#edges.has(a)) this.#edges.set(a, new Set())
    this.#edges.get(a).add(b)
  }
  remove(consumer, producer) {
    this.#edges.get(identity(consumer))?.delete(identity(producer))
  }
  async share(consumer, producer, provider) {
    const a = identity(consumer),
      b = identity(producer)
    const allowed = await Promise.all(
      [a, b].map((k) => provider.authorize(ref(k))),
    )
    if (!allowed.every((x) => x === true) || !this.#edges.get(a)?.has(b))
      throw Error('Review permissions and link')
    return provider.submit({ consumer: ref(a), producer: ref(b) })
  }
  inspect(task, rows) {
    const map = index(rows),
      id = identity(task)
    const unknown = { state: 'unknown', eligible: false, enforcement: 'local' }
    const edges = new Map()
    const keys = new Set([id])
    let satisfied = true
    for (const key of keys) {
      const row = map.get(key)
      if (!visible(row) || row.hiddenPrerequisites) return unknown
      const deps = new Set([
        ...(this.#edges.get(key) ?? []),
        ...(row.links ?? []).map(identity),
      ])
      edges.set(key, deps)
      for (const next of deps) keys.add(next)
      if (key !== id && row.complete !== true) satisfied = false
    }
    // Topological check over the union of local and shared edges.
    const counts = new Map(Array.from(keys, (k) => [k, 0]))
    for (const deps of edges.values())
      for (const k of deps) counts.set(k, counts.get(k) + 1)
    const queue = Array.from(keys).filter((k) => counts.get(k) === 0)
    for (const k of queue)
      for (const next of edges.get(k)) {
        counts.set(next, counts.get(next) - 1)
        if (counts.get(next) === 0) queue.push(next)
      }
    if (queue.length !== keys.size) return unknown
    return {
      state: satisfied ? 'satisfied' : 'unsatisfied',
      eligible:
        satisfied &&
        map.get(id).eligible === true &&
        map.get(id).complete !== true,
      enforcement: 'local',
    }
  }
  schedule(task, rows, intervals, now) {
    const status = this.inspect(task, rows)
    if (status.state === 'unknown')
      return {
        ...status,
        latest: null,
        score: null,
        notice: 'Recheck prerequisites',
      }
    const id = identity(task)
    const current = index(rows).get(id)
    const estimate = latestStarts(
      [{ ...current, id, depends: [] }],
      intervals,
      now,
    ).get(id)
    return {
      ...status,
      latest: estimate.hard,
      score: status.eligible ? (current.priority ?? 10) : null,
      notice: status.eligible ? 'Available' : 'Waiting',
    }
  }
}
