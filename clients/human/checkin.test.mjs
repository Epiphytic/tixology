import { test } from 'node:test'
import assert from 'node:assert/strict'
import { CheckIn } from './checkin.mjs'

const defaults = {
  minutes: 45,
  focus: 5,
  stress: 3,
  physical: 5,
  social: 4,
  location: 'home',
  tools: ['phone'],
  capMinor: 1200,
  currency: 'CAD',
  interruptions: true,
  objective: 'obligations',
}
function fixture() {
  let now = 0
  const profile = new Map()
  const open = () => new CheckIn(profile, () => now)
  const c = open()
  c.defaults(defaults)
  return { c, open, advance: (ms) => (now += ms) }
}
test('low energy and no spend are reviewed together with corrections', () => {
  const { c, open, advance } = fixture()
  const view = c.suggest(
    "I've got 30 minutes, low energy and no spending today",
  )
  assert.deepEqual(view.values, {
    ...defaults,
    minutes: 30,
    physical: 2,
    focus: 2,
    capMinor: 0,
  })
  assert.deepEqual(
    new Set(view.inferred),
    new Set(['minutes', 'physical', 'focus', 'capMinor']),
  )
  assert.deepEqual(c.current(), defaults)
  c.accept(view, { social: 1, focus: 3 })
  assert.equal(c.current().capMinor, 0)
  assert.equal(c.current().focus, 3)
  assert.equal(c.current().social, 1)
  assert.throws(() => c.accept(view))
  assert.deepEqual(open().current(), defaults)
  advance(30 * 60000)
  assert.deepEqual(c.current(), defaults)
  assert.equal(JSON.stringify(c), '{}')
  assert.equal(JSON.stringify(view), '{}')
})
test('focused session supports structured overrides and rejects stale suggestions', () => {
  const { c, advance } = fixture()
  const old = c.suggest('low energy')
  const view = c.suggest('I have three hours for focused work')
  c.accept(view, {
    interruptions: false,
    location: 'office',
    tools: ['laptop'],
    objective: 'income',
    stress: 1,
  })
  assert.throws(() => c.accept(old))
  assert.deepEqual(c.current(), {
    ...defaults,
    minutes: 180,
    focus: 9,
    interruptions: false,
    location: 'office',
    tools: ['laptop'],
    objective: 'income',
    stress: 1,
  })
  const values = c.current()
  values.tools.push('other')
  assert.deepEqual(c.current().tools, ['laptop'])
  advance(60 * 60000)
  assert.equal(c.current().minutes, 120)
  c.clear()
  assert.deepEqual(c.current(), defaults)
})
test('never guess unrecognized intentions, cross currencies or apply stale previews', () => {
  const { c, advance } = fixture()
  for (const patch of [
    { focus: 11 },
    { minutes: -1 },
    { currency: 'EUR' },
    { capMinor: -1 },
    { claim: true },
    { tools: [false] },
  ]) {
    assert.throws(() => c.suggest(patch))
  }
  assert.throws(() => c.suggest('send my project this balance'))
  assert.throws(() => c.suggest('not focused'))
  const preview = c.suggest({ physical: 0, currency: 'EUR', capMinor: 0 })
  assert.throws(() => {
    preview.values.tools.push('cash')
  })
  advance(10 * 60000)
  assert.throws(() => c.accept(preview))
})

test('SQLite defaults survive restart, raw conversation and overrides do not', async (t) => {
  const { DatabaseSync } = await import('node:sqlite')
  const { mkdtempSync, rmSync } = await import('node:fs')
  const { tmpdir } = await import('node:os')
  const { join } = await import('node:path')
  const dir = mkdtempSync(join(tmpdir(), 'capacity-'))
  t.after(() => rmSync(dir, { recursive: true }))
  const path = join(dir, 'profile.db')
  let db = new DatabaseSync(path)
  db.exec('CREATE TABLE profile(name TEXT PRIMARY KEY, value TEXT)')
  const store = {
    set: (k, v) =>
      db.prepare('INSERT OR REPLACE INTO profile VALUES(?,?)').run(k, v),
    get: (k) =>
      db.prepare('SELECT value FROM profile WHERE name=?').get(k)?.value,
  }
  const c = new CheckIn(store)
  c.defaults(defaults)
  c.accept(c.suggest('low energy and no spend'))
  db.close()
  db = new DatabaseSync(path)
  t.after(() => db.close())
  assert.deepEqual(new CheckIn(store).current(), defaults)
  assert.deepEqual(
    db
      .prepare('SELECT value FROM profile')
      .all()
      .map((row) => JSON.parse(row.value)),
    [defaults],
  )
})

test('ambiguous durations and qualifiers require structured correction', () => {
  const { c } = fixture()
  for (const s of [
    '1.5 hours',
    '15-30 minutes',
    'four hours low energy',
    'barely focused',
    'no spending limit',
    '90 mins focused',
  ])
    assert.throws(() => c.suggest(s))
  assert.throws(() => new CheckIn(new Map()).current(), /defaults/)
})
test('corrections, default changes and clock rollback preserve active limits', () => {
  const { c, advance } = fixture()
  c.accept(c.suggest('low energy, no spending'))
  advance(-60000)
  assert.equal(c.current().focus, 2)
  assert.equal(c.current().minutes, 45)
  advance(60000)
  const p = c.suggest({ social: 1 })
  advance(240000)
  c.accept(p)
  assert.equal(c.current().minutes, 41)
  c.defaults({ ...defaults, minutes: 90 })
  assert.equal(c.current().capMinor, 0)
  advance(41 * 60000)
  assert.equal(c.current().minutes, 90)
})
