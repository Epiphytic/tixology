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
    let state = 'satisfied'
    for (const key of closure(id, this.#edges)) {
      const item = map.get(key)
      if (!visible(item)) {
        state = 'unknown'
        break
      }
      if (key !== id && item.complete !== true) state = 'unsatisfied'
    }
    return {
      state,
      eligible: state === 'satisfied' && map.get(id)?.eligible === true,
      enforcement: 'local',
    }
  }
}
