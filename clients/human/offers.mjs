// Publish only the reviewed fields. Authenticated delivery supplies the author.
const id = (x) => typeof x === 'string' && /^[a-zA-Z0-9_-]{1,128}$/.test(x)
export class Offers {
  #clock
  #pending = new WeakSet()
  #active = new Map()
  constructor(clock = Date.now) {
    this.#clock = clock
  }
  preview(
    { origin, project, id: task, version },
    { start, end, expected, expires },
    rationale,
  ) {
    if (
      typeof origin !== 'string' ||
      !origin.startsWith('https://') ||
      new URL(origin).origin !== origin ||
      !id(project) ||
      !id(task) ||
      !Number.isSafeInteger(version) ||
      version < 1 ||
      ![start, end, expected, expires].every(Number.isSafeInteger) ||
      expires <= this.#clock() ||
      expires > start ||
      start >= end ||
      expected < start ||
      expected > end
    )
      throw Error('Check offer scope and times')
    const offer = {
      id: crypto.randomUUID(),
      task: Object.freeze({ origin, project, id: task, version }),
      start,
      end,
      expected,
      expires,
    }
    if (rationale !== undefined) {
      if (
        typeof rationale !== 'string' ||
        !rationale.trim() ||
        rationale.length > 200 ||
        /[\x00-\x1f]/.test(rationale)
      )
        throw Error('Check public rationale')
      offer.rationale = rationale
    }
    this.#pending.add(offer)
    return Object.freeze(offer)
  }
  decline(preview) {
    this.#pending.delete(preview)
  }
  confirm(preview, available) {
    if (
      !this.#pending.delete(preview) ||
      preview.expires <= this.#clock() ||
      available(preview.start, preview.end) !== true
    )
      throw Error('Review a fresh offer')
    this.#active.set(preview.id, preview)
    return preview
  }
  active(offer) {
    return this.#active.get(offer.id) === offer && offer.expires > this.#clock()
  }
  withdraw(id) {
    this.#active.delete(id)
  }
  recheck(available) {
    for (const o of this.#active.values())
      if (!this.active(o) || available(o.start, o.end) !== true)
        this.withdraw(o.id)
  }
}
