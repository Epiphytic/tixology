const main = document.querySelector('main'),
  nav = document.querySelector('nav'),
  statusLine = document.querySelector('#status'),
  account = document.querySelector('#account')
let draft = '',
  destinationId = '',
  session = '',
  view = 'Today',
  model,
  busy = false
const el = (tag, text) => {
  const node = document.createElement(tag)
  if (text !== undefined) node.textContent = text
  return node
}
function button(label, action, primary = false) {
  const b = el('button', label)
  b.type = 'button'
  b.onclick = action
  if (primary) b.className = 'primary'
  return b
}
function message(text) {
  statusLine.textContent = text
}
function reset(text = '') {
  session = ''
  draft = destinationId = ''
  view = 'Today'
  model = null
  account.replaceChildren()
  nav.replaceChildren()
  const form = el('form'),
    label = el('label', 'Pairing code'),
    input = el('input')
  input.required = true
  input.autocomplete = 'off'
  input.type = 'password'
  input.id = 'code'
  label.htmlFor = input.id
  const submit = el('button', 'Connect')
  submit.className = 'primary'
  form.append(
    el('h1', 'Connect your planner'),
    el('p', 'Enter the one-time code from your local Tix controller.'),
    label,
    input,
    submit,
  )
  form.onsubmit = async (e) => {
    e.preventDefault()
    const code = input.value
    input.value = ''
    await update({ method: 'pair', code })
  }
  main.replaceChildren(form)
  message(text)
  if (text) input.focus()
}
async function post(frame) {
  const response = await fetch('/api', {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-hid-session': session },
    body: JSON.stringify(frame),
    signal: AbortSignal.timeout(6000),
  })
  if (response.status === 403) {
    reset('Access expired. Pair again with a new code.')
    return null
  }
  if (!response.ok) throw Error()
  return response.json()
}
async function update(frame = { method: 'snapshot' }) {
  if (busy) return
  busy = true
  try {
    if (frame.method === 'pair') {
      const result = await post(frame)
      if (!result) return
      session = result.session
      frame = { method: 'snapshot' }
    }
    const fresh = await post(frame)
    if (!fresh) return
    if (
      frame.method === 'capture' &&
      /^(Saved|Already saved)/.test(fresh.notice)
    )
      draft = ''
    model = fresh
    message(
      model.stale
        ? 'Stale data. Refresh before making changes.'
        : (model.notice ?? ''),
    )
    draw()
    main.focus()
  } catch {
    if (session) {
      model = null
      nav.replaceChildren()
      main.replaceChildren(
        el('h1', 'Disconnected'),
        frame.method === 'capture'
          ? button('Retry capture', () => update(frame))
          : button('Refresh', () => update()),
      )
    }
    message('Connection lost. Reconnect to check your latest changes.')
  } finally {
    busy = false
  }
}
function draw() {
  nav.replaceChildren()
  for (const label of ['Today', 'Inbox', 'Projects', 'Calendar']) {
    const b = button(label, () => {
      view = label
      draw()
      main.focus()
    })
    if (view === label) b.setAttribute('aria-current', 'page')
    nav.append(b)
  }
  account.replaceChildren(
    button('Refresh', () => update()),
    button('Sign out', async () => {
      if (busy)
        return message('Wait for the current request to finish, then sign out.')
      try {
        await post({ method: 'logout' })
        reset()
      } catch {
        message('Could not sign out. Reconnect and try again.')
      }
    }),
  )
  const h = el('h1', view)
  main.replaceChildren(h)
  if (model.projects.some((p) => p.write)) main.append(capture())
  if (view === 'Today') today()
  if (view === 'Projects') projects()
  if (view === 'Inbox') inbox()
  if (view === 'Calendar') calendar()
  let index = 0
  for (const article of main.querySelectorAll('article')) {
    const heading = article.querySelector('h2,h3')
    if (!heading) continue
    heading.id = 'item-' + index++
    article.setAttribute('aria-labelledby', heading.id)
    for (const b of article.querySelectorAll('button'))
      b.setAttribute('aria-describedby', heading.id)
  }
}
function group(name, ...children) {
  const box = el('div')
  box.className = name
  box.append(...children)
  return box
}
function field(name, input) {
  const label = el('label', name)
  label.append(input)
  return label
}
function select(name, options, current) {
  const input = el('select')
  input.name = name
  if (name === 'focus' && !options.some(([v]) => v === current))
    options.push([current, String(current)])
  input.disabled = !!model.stale
  for (const [value, title] of options) {
    const opt = el('option', title)
    opt.value = value
    if (value === current) opt.selected = true
    input.append(opt)
  }
  return input
}
function action(label, frame, primary = false) {
  const b = button(label, () => update(frame), primary)
  b.disabled = !!model.stale
  return b
}
function capture() {
  const row = el('form')
  row.className = 'capture'
  const input = el('input')
  input.required = true
  input.maxLength = 240
  input.value = draft
  input.oninput = () => {
    draft = input.value
  }
  input.placeholder = 'What needs doing?'
  const destination = select(
    'destination',
    model.projects
      .filter((p) => p.write)
      .map((p) => [p.id, p.name + ' · ' + p.owner]),
  )
  if (destinationId) destination.value = destinationId
  destination.onchange = () => {
    destinationId = destination.value
  }
  const save = el('button', 'Capture')
  save.className = 'primary'
  save.disabled = !!model.stale
  row.append(
    field('Outcome title', input),
    field('Destination', destination),
    save,
  )
  row.onsubmit = (e) => {
    e.preventDefault()
    if (input.value.trim())
      update({
        method: 'capture',
        op: crypto.randomUUID(),
        project: destination.value,
        title: input.value.trim(),
      })
  }
  return row
}
function projectName(id) {
  const p = model.projects.find((p) => p.id === id)
  return p ? p.name + ' · ' + p.owner : ''
}
function today() {
  if (!model.capacity) {
    main.append(el('p', 'No work fits yet. Check your available time.'))
    return
  }
  const c = model.capacity
  const presets = [15, 30, 60, 90, 180].map((n) => {
    const b = action(n + ' min', { method: 'capacity', ...c, minutes: n })
    b.setAttribute('aria-pressed', String(c.minutes === n))
    return b
  })
  const focus = select(
    'focus',
    [
      [2, 'Low'],
      [6, 'Steady'],
      [9, 'High'],
    ],
    c.focus,
  )
  const location = select(
    'location',
    [
      ['home', 'Home'],
      ['studio', 'Studio'],
    ],
    c.location,
  )
  const revise = () =>
    update({
      method: 'capacity',
      minutes: c.minutes,
      focus: Number(focus.value),
      location: location.value,
    })
  focus.onchange = location.onchange = revise
  const controls = group(
    'controls',
    el('h2', 'Available time'),
    group('presets', ...presets),
    group('options', field('Energy', focus), field('Location', location)),
  )
  const stack = group('choices')
  if (!model.choices.length)
    stack.append(
      el('h2', 'No work fits right now'),
      el(
        'p',
        'Try a different location or allow 15 minutes for a scoping action.',
      ),
    )
  model.choices.forEach(({ task, ref, reason }, i) => {
    const row = el('article')
    const why = el('p', reason)
    why.hidden = true
    const details = button('Why', () => {
      why.hidden = !why.hidden
      details.setAttribute('aria-expanded', String(!why.hidden))
    })
    details.setAttribute('aria-expanded', 'false')
    const buttons = group(
      'actions',
      action('Start', { method: 'start', ...ref }, true),
      action('Later', { method: 'later', ...ref }),
      action('Delegate', { method: 'delegate', ...ref }),
      details,
    )
    if (i === 1) stack.append(el('h2', 'Other options'))
    const tag = el(
      'p',
      projectName(task.project) + (task.priority === 255 ? ' · Urgent' : ''),
    )
    const cost = task.cost
      ? task.cost.currency + ' ' + (task.cost.minor / 100).toFixed(2)
      : 'No spend'
    row.append(
      tag,
      el(i ? 'h3' : 'h2', task.title),
      el('p', task.minutes + ' min · Focus ' + task.focus + '/10 · ' + cost),
      buttons,
      why,
    )
    if (!i) {
      row.className = 'lead'
      const scale = el('div')
      scale.className = 'scale'
      scale.setAttribute('aria-hidden', 'true')
      for (let tick = 0; tick < 24; tick++)
        scale.append(el(tick < (24 * task.minutes) / c.minutes ? 'b' : 'i'))
      row.insertBefore(scale, buttons)
    }
    stack.append(row)
  })
  if (model.conflicts.length)
    controls.append(
      el('h3', 'Urgent work on hold'),
      el(
        'p',
        'Check these limits before starting · ' +
          [...new Set(model.conflicts)].join(', '),
      ),
    )
  main.append(group('day', stack, controls))
}
function inbox() {
  const rows = []
  for (const outcome of model.outcomes ?? []) {
    const row = el('article'),
      detail = el('details')
    detail.append(
      el('summary', 'Review breakdown'),
      el(
        'p',
        'Finish “Scope this outcome” and add a 20-minute investigation. The outcome stays open.',
      ),
      action(
        'Accept breakdown',
        {
          method: 'scope',
          id: outcome.id,
          version: outcome.version,
          project: outcome.project,
        },
        true,
      ),
    )
    row.append(
      el('p', projectName(outcome.project)),
      el('h2', outcome.title),
      detail,
    )
    rows.push(row)
  }
  for (const d of model.decisions ?? []) {
    const row = el('article')
    row.append(
      el('h2', d.title),
      el('p', d.consequence),
      group(
        'actions',
        ...['Approve', 'Request changes', 'Reject'].map((label, i) =>
          action(
            label,
            {
              method: 'decide',
              id: d.id,
              version: d.version,
              choice: ['approve', 'revise', 'reject'][i],
            },
            !i,
          ),
        ),
      ),
    )
    rows.push(row)
  }
  if (!rows.length)
    rows.push(
      el(
        'p',
        'No pending decisions. Capture an outcome to review its next step.',
      ),
    )
  main.append(...rows)
}
function projects() {
  for (const project of model.projects) {
    const row = el('article')
    row.append(
      el('h2', project.name),
      el(
        'p',
        project.owner +
          ' · ' +
          project.origin +
          ' · ' +
          (project.write ? 'Can edit' : 'Read only') +
          ' · ' +
          (model.stale ? 'Stale' : 'Current'),
      ),
    )
    const list = el('ul')
    for (const t of model.tasks.filter((t) => t.project === project.id))
      list.append(el('li', t.title + ' · ' + t.status))
    row.append(list)
    main.append(row)
  }
}
function calendar() {
  if (!model.reservations.length)
    main.append(el('p', 'No time reserved. Choose a task on Today.'))
  const stamp = (t) =>
    new Date(t).toLocaleString(undefined, {
      weekday: 'short',
      hour: 'numeric',
      minute: '2-digit',
    })
  for (const r of [...model.reservations].sort((a, b) => a.start - b.start)) {
    const row = el('article')
    row.append(
      el(
        'p',
        stamp(r.start) +
          ' – ' +
          stamp(r.end) +
          ' · ' +
          (r.end - r.start) / 60000 +
          ' min',
      ),
      el('h2', r.title),
    )
    if (r.protected) row.append(el('p', 'Read-only calendar import'))
    else {
      const info = { id: r.id, version: r.version }
      row.append(
        group(
          'actions',
          action('Complete', { method: 'complete', ...info }, true),
          action('Move 30 min', {
            method: 'move',
            start: r.start + 1800000,
            ...info,
          }),
          action('Cancel', { method: 'cancel', ...info }),
        ),
      )
    }
    main.append(row)
  }
}
reset()
