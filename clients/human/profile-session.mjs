import { plan } from './session.mjs'
const start = Date.UTC(2027, 0, 1)
const capacity = {
  minutes: 90,
  focus: 8,
  physical: 7,
  social: 6,
  capMinor: 0,
  currency: 'CAD',
  objective: 'throughput',
}
const policy = {
  private: { weight: 2, remaining: 45 },
  work: { weight: 1, remaining: 60 },
}
for (const size of [100, 1000, 10000]) {
  const tasks = Array.from({ length: size }, (_, i) => ({
    project: i % 2 ? 'private' : 'work',
    id: String(i),
    version: 1,
    priority: i % 255,
    minutes: 15,
    setup: 5,
    eligible: i % 4 < 2,
    depends: i % 4 >= 2 ? [String(i - 2)] : [],
  }))
  const samples = []
  let count = 0
  for (let i = 0; i < 11; i++) {
    const t = performance.now()
    count = plan(tasks, capacity, policy, start, { reserve: 5 }).length
    if (i) samples.push(performance.now() - t)
  }
  samples.sort((a, b) => a - b)
  console.log(
    size,
    'tasks',
    count,
    'slots, ms median',
    ((samples[4] + samples[5]) / 2).toFixed(2),
    'max',
    samples.at(-1).toFixed(2),
  )
}
