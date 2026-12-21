// One controller owns the clock, policy, project mapping and private database.
// HIDs send requests to that controller. They never write disconnected replicas.
import { randomUUID } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { lstatSync, realpathSync } from 'node:fs'
import { dirname, resolve } from 'node:path'

const minute = 60000
function requireValid(ok) {
  if (!ok) throw new Error('Invalid reservation or allocation')
}
function span({ start, end }) {
  requireValid(
    Number.isSafeInteger(start) &&
      Number.isSafeInteger(end) &&
      start >= 0 &&
      end > start,
  )
  return { start, end }
}
function label(value) {
  requireValid(
    typeof value === 'string' &&
      value.length > 0 &&
      value.length <= 512 &&
      !value.includes('\0'),
  )
  return value
}
function taskSlot(slot) {
  return { ...span(slot), project: label(slot.project) }
}
export function suggestion(slot) {
  return { ...taskSlot(slot), state: 'tentative' }
}

export class TimeBudget {
  #db
  #clock
  constructor(file, clock = Date.now) {
    const parent = dirname(resolve(file))
    const stat = lstatSync(parent)
    requireValid(
      stat.isDirectory() &&
        realpathSync(parent) === parent &&
        stat.uid === process.getuid() &&
        !(stat.mode & 0o077),
    )
    try {
      const target = lstatSync(file)
      requireValid(
        target.isFile() && target.uid === stat.uid && target.nlink === 1,
      )
    } catch (e) {
      if (e.code !== 'ENOENT') throw e
    }
    this.#clock = clock
    this.#db = new DatabaseSync(resolve(file))
    this.#db.exec(`
      PRAGMA busy_timeout=5000;
      CREATE TABLE IF NOT EXISTS allocation (id INTEGER PRIMARY KEY, policy TEXT);
      CREATE TABLE IF NOT EXISTS slots (
        id TEXT, occurrence INTEGER, project TEXT, start INTEGER, end INTEGER,
        state TEXT, expiry INTEGER, PRIMARY KEY(id,occurrence)
      );
      CREATE TABLE IF NOT EXISTS awards(id TEXT PRIMARY KEY,task TEXT NOT NULL,state TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS award_operations(id TEXT PRIMARY KEY,operation TEXT UNIQUE NOT NULL);
      CREATE INDEX IF NOT EXISTS busy_end ON slots(end);
    `)
  }
  close() {
    this.#db.close()
  }

  #transaction(fn) {
    this.#db.exec('BEGIN IMMEDIATE')
    try {
      const now = this.#clock()
      requireValid(Number.isSafeInteger(now))
      this.#db
        .prepare(
          "UPDATE slots SET state='expired' WHERE state='held' AND expiry<=?",
        )
        .run(now)
      const result = fn(now)
      this.#db.exec('COMMIT')
      return result
    } catch (error) {
      this.#db.exec('ROLLBACK')
      throw error
    }
  }
  #busy(start, end) {
    span({ start, end })
    return this.#db
      .prepare(
        `SELECT start,end,project,state FROM slots
      WHERE end>? AND start<? AND state IN ('held','committed','protected')
      ORDER BY start`,
      )
      .all(start, end)
  }
  busy(start, end) {
    return this.#transaction(() => this.#busy(start, end))
  }
  #policy() {
    const row = this.#db
      .prepare('SELECT policy FROM allocation WHERE id=1')
      .get()
    return row && JSON.parse(row.policy)
  }
  #usage(policy, extra = []) {
    const { start, end, contingency, projects } = policy
    const used = new Map()
    let free = end - start - contingency * minute
    for (const s of [...this.#busy(start, end), ...extra]) {
      const length = Math.min(s.end, end) - Math.max(start, s.start)
      free -= length
      if (s.project !== null) {
        const sum = (used.get(s.project) ?? 0) + length
        if (
          !Object.hasOwn(projects, s.project) ||
          sum > projects[s.project].max * minute
        )
          return { state: 'maximum' }
        used.set(s.project, sum)
      }
    }
    if (free < 0) return { state: 'contingency' }
    return { used, free }
  }
  configure({ start, end, contingency, projects }) {
    const policy = { ...span({ start, end }), contingency, projects: {} }
    requireValid(Number.isSafeInteger(contingency) && contingency >= 0)
    let minimum = contingency
    for (const [name, { min, target, max }] of Object.entries(projects)) {
      requireValid(
        [min, target, max].every(Number.isSafeInteger) &&
          min >= 0 &&
          min <= target &&
          target <= max,
      )
      minimum += min
      Object.defineProperty(policy.projects, label(name), {
        value: { min, target, max },
        enumerable: true,
      })
    }
    requireValid(minimum * minute <= end - start)
    this.#transaction(() => {
      requireValid(!this.#usage(policy).state)
      this.#db
        .prepare('INSERT OR REPLACE INTO allocation VALUES(1,?)')
        .run(JSON.stringify(policy))
    })
  }
  balance(project) {
    return this.#transaction(() => {
      const policy = this.#policy()
      requireValid(policy && Object.hasOwn(policy.projects, label(project)))
      const { min, target, max } = policy.projects[project]
      const { used, free } = this.#usage(policy)
      const spent = (used.get(project) ?? 0) / minute
      return {
        minimumRemaining: Math.max(0, min - spent),
        targetRemaining: Math.max(0, target - spent),
        maximumRemaining: max - spent,
        free: free / minute,
      }
    })
  }

  // Calendar adapter supplies a bounded series of resolved UTC occurrences.
  protect(id, series) {
    requireValid(Array.isArray(series) && series.length <= 1000)
    this.#transaction(() => {
      const key = 'calendar/' + label(id)
      this.#db.prepare('DELETE FROM slots WHERE id=?').run(key)
      series.forEach((item, i) => {
        const { start, end } = span(item)
        const collisions = this.#db
          .prepare(
            `SELECT DISTINCT id FROM slots
          WHERE end>? AND start<? AND state IN ('held','committed','protected')`,
          )
          .all(start, end)
        if (collisions.length)
          throw Object.assign(new Error('Calendar conflict'), {
            code: 'conflict',
            ids: collisions.map((row) => row.id),
          })
        this.#db
          .prepare("INSERT INTO slots VALUES(?,?,NULL,?,?,'protected',NULL)")
          .run(key, i, start, end)
      })
      const policy = this.#policy()
      if (policy) requireValid(!this.#usage(policy).state)
    })
  }
  hold(id, slot, ttl) {
    requireValid(Number.isInteger(ttl) && ttl > 0 && ttl <= 3600000)
    return this.#reserve(id, slot, ttl)
  }
  commit(id, slot) {
    return this.#reserve(id, slot, 0)
  }
  beginAward(id, slot, task, expires) {
    return this.#reserve(id, slot, 0, { task, expires })
  }
  pendingAwards() {
    return this.#db
      .prepare("SELECT id FROM awards WHERE state='unknown' ORDER BY id")
      .all()
      .map((row) => row.id)
  }
  award(id) {
    const row = this.#db
      .prepare(
        'SELECT task,state,COALESCE(operation,id) AS operation FROM awards LEFT JOIN award_operations USING(id) WHERE id=?',
      )
      .get(label(id))
    return (
      row && {
        task: JSON.parse(row.task),
        state: row.state,
        operation: row.operation,
      }
    )
  }
  settleAward(id, outcome) {
    requireValid(['claimed', 'refused'].includes(outcome))
    return this.#transaction(() => {
      const row = this.award(id)
      requireValid(row && (row.state === 'unknown' || row.state === outcome))
      if (row.state === 'unknown') {
        this.#db
          .prepare('UPDATE awards SET state=? WHERE id=?')
          .run(outcome, id)
        if (outcome === 'refused')
          requireValid(
            this.#db
              .prepare(
                "UPDATE slots SET state='cancelled' WHERE id=? AND state='committed'",
              )
              .run('award/' + id).changes === 1,
          )
      }
      return { state: outcome }
    })
  }

  #reserve(id, input, ttl, award) {
    const slot = taskSlot(input)
    const { start, end, project } = slot
    const key = (award ? 'award/' : 'task/') + label(id)
    return this.#transaction((now) => {
      if (award) {
        const existing = this.award(id)
        if (existing) {
          requireValid(
            JSON.stringify(existing.task) === JSON.stringify(award.task),
          )
          return { state: existing.state }
        }
        if (award.expires <= now) return { state: 'expired' }
      }
      const old = this.#db.prepare('SELECT * FROM slots WHERE id=?').get(key)
      if (old) {
        if (old.state === 'cancelled' && old.project === null)
          return { state: 'cancelled' }
        requireValid(
          start === old.start && end === old.end && project === old.project,
        )
        if (old.state !== 'held' || ttl) return { state: old.state }
        this.#db
          .prepare("UPDATE slots SET state='committed',expiry=NULL WHERE id=?")
          .run(key)
        return { state: 'committed' }
      }
      if (start < now || (ttl && start === now)) return { state: 'expired' }
      if (this.#busy(start, end).length) return { state: 'conflict' }
      const policy = this.#policy()
      if (policy) {
        if (start < policy.start || end > policy.end)
          return { state: 'outside' }
        const { state } = this.#usage(policy, [slot])
        if (state) return { state }
      }
      const state = ttl ? 'held' : 'committed'
      this.#db
        .prepare('INSERT INTO slots VALUES(?,0,?,?,?,?,?)')
        .run(
          key,
          project,
          start,
          end,
          state,
          ttl ? Math.min(now + ttl, start) : null,
        )
      if (award) {
        this.#db
          .prepare("INSERT INTO awards VALUES(?,?,'unknown')")
          .run(id, JSON.stringify(award.task))
        const operation = randomUUID()
        this.#db
          .prepare('INSERT INTO award_operations VALUES(?,?)')
          .run(id, operation)
        return { state: 'reserved', operation }
      }
      return { state }
    })
  }
  cancel(id) {
    return this.#transaction(() => {
      const key = 'task/' + label(id)
      this.#db
        .prepare(
          "INSERT OR IGNORE INTO slots VALUES(?,0,NULL,NULL,NULL,'cancelled',NULL)",
        )
        .run(key)
      this.#db
        .prepare(
          "UPDATE slots SET state='cancelled' WHERE id=? AND state IN ('held','committed')",
        )
        .run(key)
      return this.#db.prepare('SELECT state FROM slots WHERE id=?').get(key)
    })
  }
}
