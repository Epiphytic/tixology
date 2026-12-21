// Only authorized, unfinished rows enter this local projection. Policy keys
// identify controller-qualified projects, not labels supplied by tickets.
const objectives = ['income', 'relief', 'obligations', 'strategy', 'throughput']
const compare = (a, b) => (a === b ? 0 : a < b ? -1 : 1)
const valid = (n) => Number.isSafeInteger(n) && n >= 0
function key(project, id) {
  return JSON.stringify([project, id])
}

function filter(t, c, p) {
  if (!p || !valid(p.remaining) || !valid(p.weight)) return 'project'
  if (t.eligible !== true || t.unknown || t.stale) return 'ineligible'
  if (!valid(t.minutes) || !valid(t.setup ?? 0)) return 'estimate'
  const minimum = t.interruptible ? (t.minimum ?? t.minutes) : t.minutes
  if (!valid(minimum) || minimum > t.minutes) return 'estimate'
  const time = minimum + (t.setup ?? 0)
  if (
    !valid(c.minutes) ||
    !c.minutes ||
    time > c.minutes ||
    time > p.remaining ||
    !p.remaining
  )
    return 'time'
  if (c.interruptions && t.interruptible !== true) return 'interruptions'
  for (const field of ['focus', 'physical', 'social']) {
    if (
      t[field] !== undefined &&
      (!valid(t[field]) || !valid(c[field]) || t[field] > c[field])
    )
      return field
  }
  if (t.location && t.location !== c.location) return 'location'
  if (t.tools?.some((tool) => !c.tools?.includes(tool))) return 'tools'
  if (
    Object.hasOwn(t, 'cost') &&
    (!valid(t.cost?.minor) ||
      t.cost.currency !== c.currency ||
      !valid(c.capMinor) ||
      !valid(t.cost.fee ?? 0) ||
      t.cost.minor + (t.cost.fee ?? 0) > c.capMinor)
  )
    return 'budget'
}

function reachable(root, edges) {
  const seen = new Set([root])
  for (const item of seen) {
    for (const child of edges.get(item) ?? []) {
      seen.add(child)
      if (seen.size > 100) return 100
    }
  }
  return seen.size - 1
}

export function rank(tasks, capacity, policy, now = 0, budget) {
  if (!valid(capacity.stress ?? 0) || (capacity.stress ?? 0) > 10)
    throw Error('Invalid ranking inputs')
  const selected = [],
    deferred = [],
    edges = new Map(),
    ids = new Set()
  const goal = objectives.includes(capacity.objective)
    ? capacity.objective
    : 'obligations'
  for (const task of tasks) {
    const id = key(task.project, task.id)
    if (
      typeof task.id !== 'string' ||
      typeof task.project !== 'string' ||
      !task.id ||
      !task.project ||
      ids.has(id)
    )
      throw Error('Invalid task identity')
    ids.add(id)
    for (const dependency of task.depends ?? []) {
      const parent = key(task.project, dependency)
      if (!edges.has(parent)) edges.set(parent, new Set())
      edges.get(parent).add(id)
    }
  }
  for (const task of tasks) {
    const p = Object.hasOwn(policy, task.project) ? policy[task.project] : null
    let reason = filter(task, capacity, p)
    if (
      !reason &&
      task.cost &&
      !budget &&
      (task.cost.minor > 0 || task.cost.fee > 0)
    )
      reason = 'budget'
    if (!reason && task.cost && budget) {
      const fit = budget.check({ ...task.cost, at: task.cost.at ?? now })
      if (fit.fits !== true) reason = fit.reason || 'budget'
    }
    if (reason) {
      deferred.push({ task, reason })
      continue
    }
    const priority = task.priority ?? 10
    const effective = task.effective ?? priority
    const value = task.value?.[goal] ?? 0
    if (
      !valid(priority) ||
      priority > 255 ||
      !valid(effective) ||
      !valid(value) ||
      value > 10
    )
      throw Error('Invalid ranking inputs')
    const unlocks = reachable(key(task.project, task.id), edges)
    const urgent = task.priority === 255
    const due = Math.min(task.hard ?? Infinity, task.soft ?? Infinity)
    const urgency = Number.isFinite(due)
      ? Math.min(100, Math.max(0, 100 - (due - now) / 3600000))
      : 0
    const effort =
      task.minutes +
      (task.setup ?? 0) +
      (task.focus ?? 0) * (1 + (capacity.stress ?? 0))
    const context = task.location === capacity.location && task.location ? 5 : 0
    const score =
      effective +
      value * 20 +
      urgency +
      unlocks * (goal === 'throughput' ? 3 : 1) +
      context -
      effort / 30
    selected.push({
      task,
      unlocks,
      urgent,
      score,
      weight: p.weight,
      reason: urgent
        ? 'assigned 255'
        : goal +
          ' ' +
          value +
          ', priority ' +
          effective +
          ', urgency ' +
          Math.round(urgency) +
          ', unlocks ' +
          unlocks +
          ', effort ' +
          effort +
          ', context ' +
          context,
    })
  }
  // Choose the project first. A large external graph cannot overwhelm local policy.
  const byId = (a, b) =>
    compare(a.task.project, b.task.project) || compare(a.task.id, b.task.id)
  selected.sort(
    (a, b) =>
      b.weight - a.weight ||
      Number(b.urgent) - Number(a.urgent) ||
      b.score - a.score ||
      byId(a, b),
  )
  deferred.sort(byId)
  return { selected, deferred }
}
