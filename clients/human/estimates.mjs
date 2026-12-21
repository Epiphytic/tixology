// One instance per unlocked human profile. Never merge the private map into a ticket.
const fields = new Map([
  ['difficulty', 1], ['cognitive_demand', 1], ['emotional_cost', 0],
  ['relative_reward', 0], ['activation_cost', 0], ['physical_effort', 0], ['social_effort', 0]
])

function supported(task) {
  return [undefined, 1].includes(task.document?.ticket_schema_version)
}

function valid(field, value) {
  return fields.has(field) && (value === null ||
    (Number.isInteger(value) && value >= fields.get(field) && value <= 10))
}

function identity({origin, project, id, version}) {
  if (![origin, project, id].every(v => typeof v === 'string' && v.length)
    || !Number.isSafeInteger(version) || version < 1) throw Error('Missing task identity')
  return JSON.stringify([origin, project, id])
}

export class PersonalEstimates {
  #ratings = new Map()
  #pending = new WeakMap()

  set(task, changes) {
    const key = identity(task)
    for (const [field, value] of Object.entries(changes)) {
      if (!valid(field, value)) {
        throw Error('Invalid personal estimate')
      }
    }
    this.#ratings.set(key, {...this.#ratings.get(key), ...changes})
  }

  forPlanning(task) {
    // Deliberately lacks task identity. Keep overrides out of logs and JSON.
    const result = {}
    const ratings = this.#ratings.get(identity(task))
    const shared = supported(task) && task.document?.human_work?.version === 1
      ? task.document.human_work : {}
    for (const field of fields.keys()) {
      const value = Object.hasOwn(ratings ?? {},field)
        ? ratings[field] : shared[field]
      if (valid(field, value)) Object.defineProperty(result,field,{value})
    }
    return Object.freeze(result)
  }

  shared(task, channel) {
    identity(task)
    if (!['export','notification','search','log','prompt'].includes(channel)) {
      throw Error('Unknown shared destination')
    }
    return structuredClone(task)
  }

  preview(task, selection) {
    const key = identity(task)
    const ratings = this.#ratings.get(key)
    if (!Array.isArray(selection) || !selection.length ||
        selection.some(k => !fields.has(k) || !Object.hasOwn(ratings ?? {}, k))) {
      throw Error('Select explicit personal estimates')
    }
    const current = task.document?.human_work
    if (!supported(task) || (current !== undefined &&
        (current?.version !== 1 || current.provenance !== 'estimated'))) {
      throw Error('Preserve the existing source. Use a reviewed manual revision')
    }
    const changes = Object.freeze(Object.fromEntries(selection.map(k => [k,ratings[k]])))
    const preview = {origin:task.origin, project:task.project, id:task.id, version:task.version}
    Object.defineProperty(preview, 'changes', {value:changes})
    Object.freeze(preview)
    this.#pending.set(preview, {key, ratings, current:structuredClone(current)})
    return preview
  }

  confirm(task, preview) {
    const reference = this.#pending.get(preview)
    if (!reference || identity(task) !== reference.key || preview.version !== task.version
        || !supported(task) || JSON.stringify(task.document?.human_work) !== JSON.stringify(reference.current)
        || this.#ratings.get(reference.key) !== reference.ratings) throw Error('Preview required')
    this.#pending.delete(preview)
    return {expected_version:task.version, human_work:{
      version:1, provenance:'estimated', ...reference.current, ...preview.changes
    }}
  }

  clear() {
    this.#ratings.clear()
    this.#pending = new WeakMap()
  }
}
