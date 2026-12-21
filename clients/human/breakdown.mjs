// One signed project projection per review. The controller submits approved
// changes separately through its normal version and authorization checks.
const pending = new WeakMap()
function check(ok) {
  if (!ok) throw Error('Invalid or stale breakdown')
}
function lock(value) {
  if (value && typeof value === 'object') {
    for (const item of Object.values(value)) lock(item)
    Object.freeze(value)
  }
  return value
}
function validGraph(nodes, edges) {
  const incoming = new Map(),
    followers = new Map()
  for (const { id, version } of nodes) {
    check(
      id && !incoming.has(id) && Number.isSafeInteger(version) && version > 0,
    )
    incoming.set(id, 0)
    followers.set(id, new Set())
  }
  for (const [consumer, producer] of edges) {
    const next = followers.get(producer)
    check(next && incoming.has(consumer) && !next.has(consumer))
    next.add(consumer)
    incoming.set(consumer, incoming.get(consumer) + 1)
  }
  const queue = Array.from(incoming.keys()).filter((id) => !incoming.get(id))
  for (const id of queue) {
    for (const next of followers.get(id)) {
      const count = incoming.get(next) - 1
      incoming.set(next, count)
      if (!count) queue.push(next)
    }
  }
  check(queue.length === nodes.length)
}
function child({ id, title, kind }, path) {
  check(typeof id === 'string' && /^[a-zA-Z0-9_-]{1,128}$/.test(id))
  check(
    typeof title === 'string' &&
      title.trim() &&
      title.length <= 512 &&
      !/[\u0000-\u001f]/.test(title),
  )
  check(['action', 'outcome'].includes(kind))
  const maturity = kind === 'action' ? 'executable' : 'unscoped'
  return {
    id,
    path,
    title,
    version: 1,
    status: 'open',
    document: {
      ticket_schema_version: 1,
      planning_maturity: { version: 1, kind, maturity },
    },
  }
}
export function preview(graph, draft, now = Date.now()) {
  const { origin, project, nodes, edges } = graph
  check(graph.complete === true && origin && project)
  const parent = nodes.find((n) => n.id === draft.parent)
  const plan = parent?.document?.planning_maturity
  check(
    parent?.status === 'open' && plan?.version === 1 && plan.kind === 'outcome',
  )
  const { decision } = draft
  check(
    ['rescope', 'execute', 'delegate', 'defer', 'abandon'].includes(decision),
  )
  const record = { decision }
  if (decision === 'defer') {
    check(
      typeof draft.until === 'string' &&
        /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(draft.until) &&
        Date.parse(draft.until) > now &&
        new Date(draft.until).toISOString() ===
          draft.until.replace('Z', '.000Z'),
    )
    record.until = draft.until
  }
  if (decision === 'delegate') {
    check(
      typeof draft.principal === 'string' &&
        draft.principal.trim() &&
        draft.principal.length <= 512 &&
        !/[\u0000-\u001f]/.test(draft.principal),
    )
    record.principal = draft.principal
  }
  let items = []
  if (decision === 'execute') items = [{ ...draft.action, kind: 'action' }]
  if (decision === 'rescope') items = draft.children
  check(
    Array.isArray(items) &&
      items.length <= 64 &&
      (decision !== 'rescope' || items.length),
  )
  const children = items.map((item) => child(item, parent.path + item.id + '/'))
  const links = children.map((n) => [parent.id, n.id])
  for (const outcome of children.filter(
    (n) => n.document.planning_maturity.kind === 'outcome',
  )) {
    if (
      outcome.id.length > 122 ||
      [...nodes, ...children].some((n) => n.id === outcome.id + '-scope')
    )
      throw Error('Choose a shorter or distinct scope ID')
    const scope = child(
      {
        id: outcome.id + '-scope',
        kind: 'action',
        title: 'Scope this outcome',
      },
      outcome.path + 'scope/',
    )
    children.push(scope)
    links.push([outcome.id, scope.id])
  }
  check(Array.isArray(draft.edges ?? []) && (draft.edges ?? []).length <= 256)
  for (const [from, to] of draft.edges ?? []) {
    check(children.some((n) => n.id === from))
    links.push([from, to])
  }
  const all = [...nodes, ...children]
  check(new Set(all.map((n) => n.path)).size === all.length)
  validGraph(all, [...edges, ...links])
  const update = structuredClone(parent)
  update.version++
  update.document.scoping_decision = record
  update.document.planning_maturity.maturity =
    decision === 'defer' || decision === 'abandon' ? 'unscoped' : 'scoping'
  const review = lock({
    origin,
    project,
    parent: update,
    expected_version: parent.version,
    children,
    edges: links,
  })
  pending.set(review, JSON.stringify(graph))
  return review
}

export function approve(review, current) {
  check(pending.has(review) && pending.get(review) === JSON.stringify(current))
  pending.delete(review)
  const nodes = current.nodes.map((n) =>
    n.id === review.parent.id ? review.parent : n,
  )
  return structuredClone({
    ...current,
    nodes: [...nodes, ...review.children],
    edges: [...current.edges, ...review.edges],
  })
}
