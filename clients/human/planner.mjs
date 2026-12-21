// Disposable two-origin controller for local qualification. No live project writes.
import { randomUUID } from 'node:crypto'
import { rank } from './rank.mjs'
const minute = 60000
const conflict = 'Review this change again.'
export function workspace(clock = Date.now) {
  const projects = [
    {
      id: 'home',
      name: 'Workshop',
      owner: 'You',
      origin: 'https://house.test',
      write: true,
    },
    {
      id: 'studio',
      name: 'Workshop',
      owner: 'Studio team',
      origin: 'https://studio.test',
      write: true,
    },
    {
      id: 'club',
      name: 'Garden club',
      owner: 'Morgan',
      origin: 'https://house.test',
      write: false,
    },
  ]
  const tasks = [],
    outcomes = [],
    receipts = new Map()
  function add(project, id, title, minutes, focus, extra = {}) {
    tasks.push({
      id,
      project,
      title,
      minutes,
      focus,
      version: 1,
      status: 'open',
      ...extra,
    })
  }
  add('home', 'visit', 'Map the garden drainage', 30, 4, {
    priority: 255,
    location: 'home',
    group: 'Garden',
  })
  add('studio', 'visit', 'Review the studio floor plan', 20, 3, {
    priority: 110,
    group: 'Design',
  })
  add('home', 'seeds', 'Sort the seed packets', 15, 1, { group: 'Garden' })
  add('studio', 'parts', 'Order replacement parts', 20, 2, {
    priority: 255,
    cost: { currency: 'CAD', minor: 2400 },
    group: 'Repairs',
  })
  add('club', 'sign', 'Paint the garden sign', 45, 4, { group: 'Community' })
  const decisions = [
    {
      id: 'proof',
      version: 1,
      title: 'Approve the workshop proof?',
      consequence:
        'Approval releases the layout agent to prepare a draft. No payment or publication is authorized.',
    },
  ]
  const base = Math.ceil(clock() / (15 * minute)) * 15 * minute
  const reservations = [
    {
      id: 'imported',
      title: 'Protected time',
      start: base + 120 * minute,
      end: base + 180 * minute,
      protected: true,
    },
  ]
  let capacity = {
    minutes: 60,
    focus: 6,
    location: 'home',
    objective: 'obligations',
    currency: 'CAD',
    capMinor: 0,
  }
  let released = 0,
    active = true
  const key = (t) => t.project + '/' + t.id
  const available = (start, end, except) =>
    !reservations.some((r) => r !== except && start < r.end && end > r.start)
  const scoped = [],
    issued = new Map()
  function projection(record = true) {
    const policy = Object.fromEntries(
      projects
        .filter((p) => p.write)
        .map((p) => [p.id, { weight: 1, remaining: capacity.minutes }]),
    )
    const { selected, deferred } = rank(
      tasks.map((t) => ({ ...t, eligible: t.status === 'open' })),
      capacity,
      policy,
      clock(),
    )
    const choices = selected.slice(0, 3).map(({ task, reason }) => ({
      task,
      reason,
      ref: {
        token: randomUUID(),
        key: key(task),
        version: task.version,
        expires: clock() + 5 * minute,
      },
    }))
    if (record) {
      for (const { ref } of choices) issued.set(ref.token, ref)
      while (issued.size > 120) issued.delete(issued.keys().next().value)
    }
    const conflicts = deferred
      .filter((r) => r.task.priority === 255 && r.task.eligible)
      .map((r) => r.reason)
    return { capacity, choices, conflicts }
  }
  function change(f) {
    const project = projects.find((p) => p.id === f.project)
    if (f.method === 'snapshot') return ''
    if (f.method === 'capacity') {
      if (
        !Number.isInteger(f.minutes) ||
        f.minutes < 1 ||
        f.minutes > 240 ||
        !Number.isInteger(f.focus) ||
        f.focus < 1 ||
        f.focus > 10 ||
        !['studio', 'home'].includes(f.location)
      )
        return conflict
      capacity = {
        ...capacity,
        minutes: f.minutes,
        focus: f.focus,
        location: f.location,
      }
      return 'Suggestions updated.'
    }
    if (f.method === 'capture') {
      if (
        !project?.write ||
        typeof f.title !== 'string' ||
        !f.title.trim() ||
        f.title.length > 240 ||
        typeof f.op !== 'string' ||
        !/^[a-zA-Z0-9_-]{1,80}$/.test(f.op)
      )
        return conflict
      const intent = JSON.stringify([f.project, f.title])
      if (receipts.has(f.op))
        return receipts.get(f.op) === intent
          ? 'Already saved in Inbox.'
          : conflict
      const id = randomUUID()
      outcomes.push({ id, project: f.project, title: f.title, version: 1 })
      add(f.project, id + '-scope', 'Scope this outcome', 15, 2, {
        parent: id,
        group: f.title,
        priority: 90,
      })
      receipts.set(f.op, intent)
      return 'Saved in Inbox with a 15-minute scoping action.'
    }
    if (f.method === 'scope') {
      const i = outcomes.findIndex(
        (o) =>
          o.id === f.id && o.version === f.version && o.project === f.project,
      )
      if (i < 0 || !project?.write) return conflict
      const [outcome] = outcomes.splice(i, 1)
      const scope = tasks.find((t) => t.parent === outcome.id)
      const slot = reservations.findIndex((r) => r.key === key(scope))
      if (slot >= 0) reservations.splice(slot, 1)
      scoped.push({ ...outcome, version: outcome.version + 1 })
      scope.status = 'completed'
      scope.version++
      add(f.project, randomUUID(), 'Investigate · ' + outcome.title, 20, 3, {
        parent: outcome.id,
        group: 'Next action',
      })
      return 'Scoping complete. The outcome remains open.'
    }
    if (f.method === 'decide') {
      const i = decisions.findIndex(
        (d) => d.id === f.id && d.version === f.version,
      )
      if (i < 0 || !['approve', 'reject', 'revise'].includes(f.choice))
        return conflict
      if (f.choice === 'approve') released++
      decisions.splice(i, 1)
      return f.choice === 'approve'
        ? 'Approved. The layout agent may start.'
        : f.choice === 'reject'
          ? 'Rejected. The agent remains blocked.'
          : 'Changes requested. The agent remains blocked.'
    }
    if (['cancel', 'move', 'complete'].includes(f.method)) {
      const i = reservations.findIndex(
        (r) => !r.protected && r.id === f.id && r.version === f.version,
      )
      if (i < 0) return conflict
      const r = reservations[i]
      if (f.method === 'move') {
        const end = f.start + r.end - r.start
        if (
          !Number.isSafeInteger(f.start) ||
          f.start < clock() ||
          !Number.isSafeInteger(end) ||
          end > 8640000000000000
        )
          return conflict
        if (!available(f.start, end, r))
          return 'That time is protected or already reserved.'
        Object.assign(r, { start: f.start, end, version: r.version + 1 })
        return 'Time moved.'
      }
      const task = tasks.find((t) => key(t) === r.key)
      task.status = f.method === 'complete' ? 'completed' : 'open'
      task.version++
      reservations.splice(i, 1)
      return f.method === 'complete' ? 'Task completed.' : 'Time released.'
    }
    if (['start', 'later', 'delegate'].includes(f.method)) {
      const saved = issued.get(f.token)
      if (
        !saved ||
        saved.key !== f.key ||
        saved.expires !== f.expires ||
        saved.version !== f.version
      )
        return conflict
      const choice = projection(false).choices.find(
        (c) => c.ref.key === f.key && c.ref.version === f.version,
      )
      if (
        !choice ||
        !Number.isSafeInteger(f.expires) ||
        f.expires <= clock() ||
        f.expires > clock() + 5 * minute
      )
        return conflict
      const task = tasks.find((t) => key(t) === f.key)
      if (f.method === 'start') {
        const start = clock(),
          end = start + minute * task.minutes
        if (!available(start, end))
          return 'That time is protected or already reserved.'
        reservations.push({
          id: randomUUID(),
          key: f.key,
          title: task.title,
          version: 1,
          start,
          end,
        })
      }
      task.version++
      task.status = {
        later: 'deferred',
        delegate: 'delegation requested',
        start: 'scheduled',
      }[f.method]
      return {
        later: 'Deferred for this session.',
        delegate: 'Delegation requested. No permissions changed.',
        start: 'Time reserved. See Calendar to finish or move it.',
      }[f.method]
    }
    return conflict
  }
  return {
    authorized: () => active,
    close: () => {
      active = false
    },
    call: async (f) => {
      if (!active) throw Error('Revoked')
      const notice = change(f)
      return structuredClone({
        projects,
        tasks,
        outcomes,
        scoped,
        decisions,
        reservations,
        released,
        notice,
        ...projection(),
      })
    },
  }
}
