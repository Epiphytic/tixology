// Tasks are remaining work with distinct occurrence keys. A wait consumes wall
// time after an action. Working intervals are resolved in advance by the HID.
const minute = 60000
function valid(ok) {
  if (!ok) throw Error('Invalid planning graph or calendar')
}
function subtract(intervals, end, duration) {
  let lo = 0,
    hi = intervals.length
  while (lo < hi) {
    const mid = (lo + hi) >>> 1
    if (intervals[mid][0] < end) lo = mid + 1
    else hi = mid
  }
  if (!duration) return Number.isFinite(end) ? end : null
  for (let i = lo - 1; i >= 0; i--) {
    const [start, finish] = intervals[i]
    const cursor = Math.min(end, finish)
    if (cursor - start >= duration) return cursor - duration
    duration -= cursor - start
  }
  return null
}

export function latestStarts(tasks, intervals, now) {
  valid(Number.isSafeInteger(now))
  let previous = -Infinity
  for (const [from, to] of intervals) {
    valid(
      Number.isSafeInteger(from) &&
        Number.isSafeInteger(to) &&
        from >= previous &&
        from < to,
    )
    previous = to
  }
  const graph = new Map()
  for (const task of tasks) {
    const { id, minutes, wait = 0, depends = [], eligible } = task
    valid(
      typeof id === 'string' &&
        id &&
        !graph.has(id) &&
        Array.isArray(depends) &&
        new Set(depends).size === depends.length,
    )
    for (const value of [minutes, wait])
      valid(
        value == null ||
          (Number.isSafeInteger(value) && value >= 0 && value <= 525600),
      )
    for (const value of [task.hard, task.soft])
      valid(value == null || Number.isSafeInteger(value))
    const result = {
      eligible: eligible === true,
      basis: 'estimate',
      unknown: minutes == null || wait == null,
      impossible: false,
      hard: null,
      soft: null,
    }
    graph.set(id, {
      id,
      minutes,
      wait,
      depends,
      result,
      children: [],
      count: 0,
    })
  }
  for (const item of graph.values()) {
    for (const id of item.depends) {
      const parent = graph.get(id)
      if (!parent) {
        item.result.unknown = true
        continue
      }
      parent.children.push(item)
      item.count++
    }
  }
  const order = [...graph.values()].filter((t) => t.count === 0)
  for (const item of order) {
    for (const next of item.children) {
      next.result.unknown ||= item.result.unknown
      if (!--next.count) order.push(next)
    }
  }
  valid(order.length === graph.size)
  // Mirror the working intervals to use the same arithmetic going forward.
  // Each branch inherits actual completion time, not a sibling's missed deadline.
  const mirrored = intervals.toReversed().map(([from, to]) => [-to, -from])
  for (const item of order) {
    if (item.result.unknown) continue
    let available = now
    for (const id of item.depends)
      available = Math.max(available, graph.get(id).finish)
    const finish = subtract(mirrored, -available, item.minutes * minute)
    item.finish = finish === null ? Infinity : -finish + item.wait * minute
  }
  for (const item of order.toReversed()) {
    for (const parent of item.depends) {
      if (graph.has(parent))
        graph.get(parent).result.unknown ||= item.result.unknown
    }
  }
  for (const field of ['hard', 'soft']) {
    const due = new Map(tasks.map((task) => [task.id, task[field] ?? Infinity]))
    for (const item of order.toReversed()) {
      const deadline = due.get(item.id)
      if (deadline === Infinity || item.result.unknown) continue
      const start = subtract(
        intervals,
        deadline - item.wait * minute,
        item.minutes * minute,
      )
      item.result[field] = start
      if (
        field === 'hard' &&
        (start === null || start < now || item.finish > deadline)
      )
        item.result.impossible = true
      for (const parent of item.depends)
        due.set(parent, Math.min(due.get(parent), start ?? -Infinity))
    }
  }
  return new Map(order.map(({ id, result }) => [id, result]))
}
