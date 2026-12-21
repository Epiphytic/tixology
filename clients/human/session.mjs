import { rank } from './rank.mjs'
const minute = 60000
const issued = new WeakMap()
function nonnegative(n) {
  if (!Number.isSafeInteger(n) || n < 0) throw Error('Invalid time or energy')
  return n
}
export function plan(
  tasks,
  capacity,
  policy,
  start,
  { reserve = 0, rest = 5, switching = 3, busy = [], budget } = {},
) {
  const end =
    start + (nonnegative(capacity.minutes) - nonnegative(reserve)) * minute
  nonnegative(rest)
  nonnegative(switching)
  const available = structuredClone(policy),
    c = structuredClone(capacity)
  const slots = []
  const ledger = budget?.projection()
  let cursor = start,
    previous
  const remaining = [...tasks]
  // Recheck feasibility after every choice; cap recommendations per session.
  for (let index = 0; remaining.length && index < 32 && cursor < end; index++) {
    const options = rank(remaining, c, available, cursor, ledger).selected
    let best
    for (const { task, reason, urgent, weight } of options) {
      const change =
        previous &&
        (previous.project !== task.project || previous.group !== task.group)
      const pause = previous ? rest : 0
      const transition = change ? switching : 0
      const overhead = pause + transition + (task.setup ?? 0)
      const limit =
        Math.min(
          available[task.project].remaining,
          Math.floor((end - cursor) / minute),
        ) - overhead
      const work = Math.min(task.minutes, limit)
      if (
        work <
          (task.interruptible
            ? (task.minimum ?? task.minutes)
            : task.minutes) ||
        work + overhead <= 0
      )
        continue
      const finish = cursor + (work + overhead) * minute
      if (busy.some((b) => cursor < b.end && finish > b.start)) continue
      if (best && (best.weight !== weight || best.urgent !== urgent)) break
      if (!best || !change)
        best = {
          task,
          reason,
          weight,
          urgent,
          start: cursor,
          end: finish,
          work,
          rest: pause,
          switching: transition,
        }
      if (!change) break
    }
    if (!best) break
    const { task } = best
    remaining.splice(remaining.indexOf(task), 1)
    const choice = Object.freeze({
      ...best,
      task: Object.freeze(structuredClone(task)),
    })
    issued.set(choice, { id: crypto.randomUUID(), task: structuredClone(task) })
    slots.push(choice)
    available[task.project].remaining -= (best.end - cursor) / minute
    c.minutes = Math.floor((end - best.end) / minute)
    if (task.cost) {
      const minor = task.cost.minor + (task.cost.fee ?? 0)
      ledger?.entry({
        id: crypto.randomUUID(),
        kind: 'commitment',
        currency: task.cost.currency,
        minor,
        at: task.cost.at ?? cursor,
      })
      c.capMinor -= minor
    }
    c.focus = Math.min(
      10,
      Math.max(
        0,
        c.focus -
          nonnegative(task.depletion ?? 0) +
          nonnegative(task.recovery ?? 0),
      ),
    )
    previous = task
    cursor = best.end
  }
  return slots
}
export async function respond(choice, action, controller) {
  const record = issued.get(choice)
  if (!record) throw Error('Original suggestion required')
  if (record.response) return record.response
  if (['decline', 'defer', 'delegate'].includes(action))
    return (record.response = Object.freeze({ state: action }))
  const { task, id } = record
  const auto = action === 'auto'
  if (
    (!auto && action !== 'accept') ||
    (auto && controller.authorized?.(choice) !== true)
  )
    return { state: 'consent' }
  const fresh = await controller.read(task.project, task.id)
  if (record.response) return record.response
  if (
    !fresh?.eligible ||
    fresh.project !== task.project ||
    fresh.id !== task.id ||
    !Number.isSafeInteger(task.version) ||
    fresh.version !== task.version ||
    controller.now() > choice.start ||
    (auto && controller.authorized(choice) !== true)
  )
    return { state: 'replan' }
  const slot = { project: task.project, start: choice.start, end: choice.end }
  const result = controller.ledger.commit(id, slot)
  if (result.state !== 'committed') return { state: 'replan' }
  if (!auto)
    return (record.response = Object.freeze({ state: 'committed', id }))
  record.response = Object.freeze({ state: 'unknown', id })
  record.controller = controller
  let outcome
  try {
    outcome = await controller.claim({
      project: task.project,
      id: task.id,
      expected_version: task.version,
      operation_id: id,
    })
  } catch {
    return record.response
  }
  return settle(record, outcome)
}

function settle(record, outcome) {
  const { id, controller } = record
  if (record.response.state === 'unknown' && outcome === 'claimed')
    record.response = Object.freeze({ state: 'claimed', id })
  if (record.response.state === 'unknown' && outcome === 'refused')
    record.response = Object.freeze({ state: 'cleanup', id })
  if (record.response.state === 'cleanup') {
    try {
      if (controller.ledger.cancel(id).state === 'cancelled')
        record.response = Object.freeze({ state: 'replan', id })
    } catch {
      /* Return cleanup explicitly and keep the local receipt. */
    }
  }
  return record.response
}

export async function reconcile(choice, controller) {
  const record = issued.get(choice)
  if (!record || record.controller !== controller)
    throw Error('Original controller required')
  if (record.response.state === 'unknown') {
    const outcome = await controller.lookup(
      record.id,
      record.task.project,
      record.task.id,
    )
    return settle(record, outcome)
  }
  return settle(record)
}
