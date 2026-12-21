const identity = ({ origin, project, id }) => {
  if (![origin, project, id].every((k) => typeof k === 'string' && k.length))
    throw Error('Missing task identity')
  return JSON.stringify([origin, project, id])
}
function observation({ minutes, energy, emotional, reward }) {
  if (
    ![minutes, energy, emotional, reward].every(Number.isInteger) ||
    minutes < 0 ||
    minutes > 525600 ||
    Math.abs(energy) > 10 ||
    Math.min(emotional, reward) < 0 ||
    Math.max(emotional, reward) > 10
  )
    throw Error('Review observation')
  return { minutes, energy, emotional, reward }
}
function median(values) {
  const ordered = values.sort((a, b) => a - b)
  return (
    (ordered[Math.floor((ordered.length - 1) / 2)] +
      ordered[Math.floor(ordered.length / 2)]) /
    2
  )
}
export class Feedback {
  #rows = new Map()
  #deferrals = new Map()
  #enabled = true
  enabled(flag) {
    this.#enabled = flag === true
  }
  record(task, actual) {
    if (!this.#enabled) return null
    const { minutes, confidence } = task
    if (
      (minutes != null && (!Number.isSafeInteger(minutes) || minutes < 0)) ||
      (confidence != null &&
        (!Number.isFinite(confidence) || confidence < 0 || confidence > 1))
    )
      throw Error('Check original estimate')
    const id = crypto.randomUUID()
    const key = identity(task)
    this.#rows.set(id, {
      id,
      key,
      original: { minutes, confidence },
      actual: observation(actual),
    })
    this.#deferrals.delete(key)
    return id
  }
  correct(id, actual) {
    const row = this.#rows.get(id)
    if (!this.#enabled || !row) throw Error('No editable observation')
    row.actual = observation(actual)
  }
  defer(task) {
    if (this.#enabled) {
      const key = identity(task)
      this.#deferrals.set(key, (this.#deferrals.get(key) ?? 0) + 1)
    }
  }
  estimate(task) {
    const key = identity(task)
    const rows = this.#enabled
      ? [...this.#rows.values()].filter((row) => row.key === key)
      : []
    const summary = {
      minutes: task.minutes,
      sampleSize: rows.length,
      smallerStep: this.#enabled && this.#deferrals.get(key) >= 3,
    }
    if (rows.length < 3) return summary
    const known = rows.filter((r) => r.original.minutes != null)
    const stat = (k) => median(rows.map((r) => r.actual[k]))
    return {
      ...summary,
      minutes: Math.ceil(stat('minutes')),
      bias:
        known.length >= 3
          ? median(known.map((r) => r.actual.minutes - r.original.minutes))
          : null,
      recovery: Math.max(0, Math.floor(-stat('energy'))),
      depletion: Math.max(0, Math.ceil(stat('energy'))),
      emotional: stat('emotional'),
      reward: stat('reward'),
    }
  }
  export() {
    if (!this.#enabled) return []
    return structuredClone([...this.#rows.values()])
  }
  clear() {
    this.#rows.clear()
    this.#deferrals.clear()
  }
}
