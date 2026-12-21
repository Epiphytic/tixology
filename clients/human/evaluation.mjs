import { rank } from './rank.mjs'
import { pathToFileURL } from 'node:url'
const goals = ['income', 'relief', 'obligations', 'strategy', 'throughput']
const slot = 1800000

// Independent mornings. Every policy sees the same fixture and hard limits.
function run(objective) {
  const metrics = {
    objective,
    missed: 0,
    overload: 0,
    switches: 0,
    unaffordable: 0,
    declined: 0,
    starved: 0,
    unlocked: 0,
  }
  for (let day = 0; day < 30; day++) {
    const start = Date.UTC(2027, 0, day + 1, 9)
    const tasks = Array.from({ length: 24 }, (_, i) => ({
      project: i % 3 ? 'work' : 'home',
      id: String(i),
      minutes: 30,
      eligible: true,
      priority: i === 1 ? 255 : 10 + (i % 4),
      hard: i % 5 === 0 ? start + slot * (1 + (i % 8)) : undefined,
      value: { [goals[(i + day) % 5]]: 9 },
      ...(i === 11 ? { cost: { currency: 'CAD', minor: 1 } } : {}),
    }))
    for (let i = 0; i < 6; i++)
      tasks.push({
        project: 'work',
        id: 'child' + i,
        minutes: 30,
        eligible: false,
        depends: ['4'],
      })
    const policy = {
      work: { remaining: 210, weight: 1 },
      home: { remaining: 210, weight: 1 },
    }
    const capacity = { minutes: 30, capMinor: 0, currency: 'CAD', objective }
    const finished = new Map(),
      declined = new Set(),
      served = new Set()
    let prior
    for (let i = 0; i < 8; i++) {
      const now = start + i * slot
      const appointment = day % 4
      if (i === appointment) continue
      const live = tasks.filter(
        (t) => !finished.has(t.id) && !declined.has(t.id),
      )
      const rows = rank(live, capacity, policy, now).selected
      if (objective === 'baseline')
        rows.sort(
          (a, b) =>
            b.task.priority - a.task.priority ||
            Number(a.task.id) - Number(b.task.id),
        )
      if (objective === 'relief' && !served.has('home'))
        rows.sort(
          (a, b) =>
            Number(b.task.project === 'home') -
            Number(a.task.project === 'home'),
        )
      if (i === (appointment + 1) % 8 && rows.length) {
        declined.add(rows.shift().task.id)
        metrics.declined++
      }
      if (!rows.length) continue
      const { task, unlocks } = rows[0]
      finished.set(task.id, now + task.minutes * 60000)
      if (task.cost?.minor > capacity.capMinor) metrics.unaffordable++
      if (
        now < start + (appointment + 1) * slot &&
        finished.get(task.id) > start + appointment * slot
      )
        metrics.overload++
      if (prior && prior !== task.project) metrics.switches++
      prior = task.project
      served.add(prior)
      policy[prior].remaining -= task.minutes
      metrics.unlocked += unlocks
    }
    for (const t of tasks)
      if (t.hard && (finished.get(t.id) ?? Infinity) > t.hard) metrics.missed++
    metrics.starved += 2 - served.size
  }
  return metrics
}
export function evaluate() {
  return ['baseline', ...goals].map(run)
}
if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(process.argv[1]).href
) {
  const start = performance.now()
  const rows = evaluate()
  const elapsed = performance.now() - start
  console.table(rows)
  console.log('six policies × 30 days', elapsed.toFixed(2), 'ms')
}
