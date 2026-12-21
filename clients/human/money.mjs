// Opening balances exclude every posted event. The controller reconciles
// receipts before marking them settled. No payment or exchange API exists.
const valid = (n) => Number.isSafeInteger(n) && n >= 0
const code = (s) => typeof s === 'string' && /^[A-Z]{3}$/.test(s)
const fail = (reason) => ({ fits: false, reason })
export class Budget {
  #opening = new Map()
  #events = new Map()
  constructor(balances) {
    for (const [currency, value] of Object.entries(balances)) {
      if (!code(currency) || !valid(value)) throw Error('Check opening balance')
      this.#opening.set(currency, BigInt(value))
    }
  }
  projection() {
    const copy = new Budget({})
    copy.#opening = new Map(this.#opening)
    copy.#events = new Map(this.#events)
    return copy
  }
  entry({
    id,
    kind,
    currency,
    minor,
    at,
    interval = 0,
    count = 1,
    settled = false,
  }) {
    if (
      typeof id !== 'string' ||
      !id ||
      !['income', 'refund', 'commitment'].includes(kind) ||
      !code(currency) ||
      ![minor, at, interval, count].every(valid) ||
      count < 1 ||
      count > 366 ||
      typeof settled !== 'boolean' ||
      (count > 1 && (!interval || kind !== 'commitment')) ||
      !valid(at + (count - 1) * interval)
    )
      throw Error('Review ledger entry')
    const row = { id, kind, currency, minor, at, interval, count }
    const prior = this.#events.get(id)
    if (
      prior &&
      (Object.keys(row).some((k) => row[k] !== prior[k]) ||
        (prior.settled && !settled))
    )
      throw Error('Conflicting receipt')
    this.#events.set(id, { ...row, settled })
  }
  check({ currency, minor, at, fee = 0 }) {
    if (!code(currency) || !this.#opening.has(currency)) return fail('currency')
    if (![minor, at, fee].every(valid)) return fail('unknown')
    const cashflow = [
      { at, delta: -BigInt(minor) - BigInt(fee), proposed: true },
    ]
    for (const row of this.#events.values()) {
      if (row.currency !== currency) continue
      if (row.kind !== 'commitment' && !row.settled) continue
      for (let i = 0; i < row.count; i++)
        cashflow.push({
          at: row.at + i * row.interval,
          delta: BigInt(row.minor) * (row.kind === 'commitment' ? -1n : 1n),
        })
    }
    cashflow.sort(
      (a, b) =>
        a.at - b.at ||
        Number(b.delta > 0n) - Number(a.delta > 0n) ||
        Number(!!a.proposed) - Number(!!b.proposed),
    )
    let available = this.#opening.get(currency)
    for (const row of cashflow) {
      available += row.delta
      if (available < 0n)
        return fail(row.proposed ? 'insufficient' : 'commitment')
    }
    return { fits: true }
  }
}
