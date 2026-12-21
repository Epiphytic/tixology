// The profile store belongs to an unlocked controller. Never include capacity
// in project requests. Only accepted defaults are written to persistent storage.
const key = 'capacity.v1'
const fields = [
  'minutes',
  'focus',
  'stress',
  'physical',
  'social',
  'location',
  'tools',
  'capMinor',
  'currency',
  'interruptions',
  'objective',
]
const text = (v) =>
  typeof v === 'string' &&
  v.trim() &&
  v.length <= 128 &&
  !/[\u0000-\u001f]/.test(v)
function validate(base, patch) {
  if (
    !patch ||
    typeof patch !== 'object' ||
    Array.isArray(patch) ||
    Object.keys(patch).some((k) => !fields.includes(k))
  )
    throw Error('Unknown capacity field')
  const v = { ...base, ...patch }
  if (
    !Number.isInteger(v.minutes) ||
    v.minutes < 1 ||
    v.minutes > 1440 ||
    !['focus', 'stress', 'physical', 'social'].every(
      (k) => Number.isInteger(v[k]) && v[k] >= 0 && v[k] <= 10,
    ) ||
    !text(v.location) ||
    !text(v.objective) ||
    typeof v.interruptions !== 'boolean' ||
    !Array.isArray(v.tools) ||
    v.tools.length > 32 ||
    !v.tools.every(text) ||
    !Number.isSafeInteger(v.capMinor) ||
    v.capMinor < 0 ||
    typeof v.currency !== 'string' ||
    !/^[A-Z]{3}$/.test(v.currency) ||
    (base.currency !== v.currency && !Object.hasOwn(patch, 'capMinor'))
  )
    throw Error('Check capacity values')
  return structuredClone(v)
}
function infer(input) {
  const values = {}
  const s = input.toLowerCase().trim()
  if (
    s.length > 512 ||
    /\b(not|never|without|cannot|can't|less|barely|hardly|limit|longer)\b/.test(
      s,
    )
  )
    throw Error('Use explicit capacity fields')
  const times = [...s.matchAll(/\b(\d+|one|two|three)\s+(hours?|minutes?)\b/g)]
  if (
    times.length > 1 ||
    /[0-9]\s*[-.,–]\s*[0-9]|[-–]\s*\d/.test(s) ||
    /\b(hours?|minutes?|hrs?|mins?|half)\b/.test(
      s.replace(times[0]?.[0] ?? '', ''),
    )
  )
    throw Error('Choose a single duration')
  if (times.length) {
    const [, number, unit] = times[0]
    values.minutes =
      ({ one: 1, two: 2, three: 3 }[number] ?? Number(number)) *
      (unit.startsWith('hour') ? 60 : 1)
  }
  if (/\blow energy\b/.test(s)) Object.assign(values, { physical: 2, focus: 2 })
  if (/\bfocused\b/.test(s)) {
    if (values.focus) throw Error('Confirm focus level')
    values.focus = 9
  }
  if (/\bno (spend|spending)\b/.test(s)) values.capMinor = 0
  if (!Object.keys(values).length) throw Error('No recognized capacity fields')
  return values
}
export class CheckIn {
  #store
  #clock
  #active
  #pending = new WeakMap()
  constructor(store, clock = Date.now) {
    this.#store = store
    this.#clock = clock
  }
  defaults(values) {
    const saved = validate({}, values)
    this.#store.set(key, JSON.stringify(saved))
    this.#pending = new WeakMap()
  }
  #base() {
    const saved = this.#store.get(key)
    if (saved === undefined) throw Error('Configure capacity defaults first')
    return validate({}, JSON.parse(saved))
  }
  current() {
    const now = this.#clock()
    if (this.#active && now < this.#active.until) {
      return structuredClone({
        ...this.#active.values,
        minutes: Math.ceil(
          (this.#active.until - Math.max(now, this.#active.from)) / 60000,
        ),
      })
    }
    this.#active = undefined
    return this.#base()
  }
  suggest(input) {
    const inferred = typeof input === 'string'
    const patch = inferred ? infer(input) : input
    const values = validate(this.current(), patch)
    Object.freeze(values.tools)
    const preview = Object.freeze(
      Object.defineProperties(
        {},
        {
          values: { value: Object.freeze(values) },
          inferred: {
            value: Object.freeze(inferred ? Object.keys(patch) : []),
          },
        },
      ),
    )
    this.#pending.set(preview, {
      time: this.#clock(),
      base: this.#store.get(key),
      session: this.#active,
      duration: Object.hasOwn(patch, 'minutes'),
    })
    return preview
  }
  accept(preview, corrections = {}) {
    this.current()
    const p = this.#pending.get(preview)
    const now = this.#clock()
    if (
      !p ||
      p.base !== this.#store.get(key) ||
      p.session !== this.#active ||
      now < p.time ||
      now - p.time >= 300000
    )
      throw Error('Review capacity again')
    const values = validate(preview.values, corrections)
    this.clear()
    this.#active = {
      from: now,
      until:
        p.session && !p.duration && !Object.hasOwn(corrections, 'minutes')
          ? p.session.until
          : now + values.minutes * 60000,
      values,
    }
  }
  clear() {
    this.#pending = new WeakMap()
    this.#active = undefined
  }
}
