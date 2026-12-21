import test from 'node:test'
import assert from 'node:assert/strict'
import { preview, approve } from './breakdown.mjs'

const plan = (kind, maturity) => ({ version: 1, kind, maturity })
const parent = {
  id: 'p',
  title: 'Move',
  version: 2,
  status: 'open',
  path: '/task/p/',
  document: {
    planning_maturity: plan('outcome', 'unscoped'),
    human_work: { duration_minutes: 60 },
  },
}
const scope = {
  id: 'scope',
  version: 3,
  status: 'completed',
  path: '/task/p/scope/',
  document: {
    planning_maturity: plan('action', 'executable'),
  },
}
const graph = {
  origin: 'https://a.test',
  project: 'life',
  complete: true,
  nodes: [parent, scope],
  edges: [['p', 'scope']],
}
const draft = {
  parent: 'p',
  decision: 'rescope',
  children: [
    { id: 'pack', title: 'Pack', kind: 'outcome' },
    { id: 'date', title: 'Choose date', kind: 'action' },
  ],
  edges: [['pack', 'date']],
}
test('a short session leaves a next action and preserves completed work', () => {
  const review = preview(graph, draft)
  assert.equal(review.children.length, 3)
  assert.equal(review.children[2].title, 'Scope this outcome')
  assert.deepEqual(review.edges, [
    ['p', 'pack'],
    ['p', 'date'],
    ['pack', 'pack-scope'],
    ['pack', 'date'],
  ])
  const result = approve(review, graph)
  assert.equal(result.nodes[0].status, 'open')
  assert.deepEqual(result.nodes[1], scope)
  assert.equal(result.nodes[0].document.planning_maturity.maturity, 'scoping')
  assert.deepEqual(
    result.nodes[0].document.human_work,
    parent.document.human_work,
  )
  assert.equal(result.nodes[2].document.planning_maturity.maturity, 'unscoped')
  assert.equal(
    result.nodes[3].document.planning_maturity.maturity,
    'executable',
  )
  assert.equal(result.nodes[4].path, '/task/p/pack/scope/')
  assert.throws(() => approve(review, graph))
  assert.equal(graph.nodes.length, 2)
  assert.equal(graph.nodes[0].document.planning_maturity.maturity, 'unscoped')
})
test('reject cycles, stale input, inaccessible branches and changes to completed work', () => {
  for (const edges of [
    [['pack', 'p']],
    [['pack', 'unknown']],
    [['scope', 'date']],
    [
      ['pack', 'date'],
      ['date', 'pack'],
    ],
  ]) {
    assert.throws(() => preview(graph, { ...draft, edges }))
  }
  assert.throws(() => preview({ ...graph, complete: false }, draft))
  assert.throws(() =>
    preview(graph, {
      ...draft,
      children: [{ id: 'scope', kind: 'action', title: 'Replace' }],
    }),
  )
  const p = preview(graph, draft)
  assert.throws(() => {
    p.children[0].title = 'tampered'
  })
  assert.throws(() => approve({ ...p }, graph))
  for (const delta of [
    { project: 'family' },
    { nodes: [parent, { ...scope, version: 4 }] },
    { edges: [] },
  ]) {
    assert.throws(() => approve(p, { ...graph, ...delta }))
  }
})
test('defer, abandon, delegate, direct work and subsequent scoping stay explicit', () => {
  for (const decision of ['defer', 'abandon', 'delegate', 'execute']) {
    const input = { parent: 'p', decision }
    if (decision === 'delegate') input.principal = 'person'
    if (decision === 'defer') input.until = '2027-01-10T12:00:00Z'
    if (decision === 'execute')
      input.action = { id: 'call', title: 'Call mover' }
    const result = approve(preview(graph, input, Date.UTC(2026, 0)), graph)
    assert.equal(result.nodes[0].document.scoping_decision.decision, decision)
    assert.equal(result.nodes[0].status, 'open')
    assert.equal(result.nodes[0].document.planning_maturity.kind, 'outcome')
    assert.equal(result.nodes.length, decision === 'execute' ? 3 : 2)
    const again = approve(preview(result, draft), result)
    assert.equal(again.nodes[0].version, 4)
    assert.deepEqual(again.nodes[1], scope)
  }
  assert.throws(() => preview(graph, { decision: 'delegate', parent: 'p' }))
  assert.throws(() => preview(graph, { decision: 'execute', parent: 'p' }))
})

test('reject invalid deferrals, unbounded delegates and scope ID collisions', () => {
  const defer = (until) =>
    preview(graph, { parent: 'p', decision: 'defer', until }, Date.UTC(2026, 0))
  for (const until of [
    '2027-02-31T00:00:00Z',
    'Jan 10 2027 12:00 Z',
    '2025-01-01T00:00:00Z',
  ])
    assert.throws(() => defer(until))
  assert.throws(() =>
    preview(graph, { parent: 'p', decision: 'delegate', principal: 'a\nb' }),
  )
  assert.throws(() =>
    preview(graph, {
      parent: 'p',
      decision: 'delegate',
      principal: 'x'.repeat(513),
    }),
  )
  for (const id of ['x'.repeat(123), 'pack-scope']) {
    const children = [
      ...draft.children,
      { id, title: 'Another', kind: 'outcome' },
    ]
    assert.throws(() => preview(graph, { ...draft, children }), /scope ID/)
  }
})
