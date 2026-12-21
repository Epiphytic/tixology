const main = document.querySelector('main'),
  nav = document.querySelector('nav'),
  statusLine = document.querySelector('#status'),
  account = document.querySelector('#account')
let session = '',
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
    model = fresh
    message(model.stale ? 'Stale data. Refresh before making changes.' : '')
    draw()
  } catch {
    if (session) {
      model = null
      main.replaceChildren(
        el('h1', 'Disconnected'),
        button('Refresh', () => update()),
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
      if (busy) return
      try {
        await post({ method: 'logout' })
      } finally {
        reset()
      }
    }),
  )
  const h = el('h1', view)
  main.replaceChildren(h)
  if (view === 'Projects') {
    for (const project of model.projects) {
      const row = el('article')
      row.append(
        el('h2', project.name),
        el('p', project.owner + ' · ' + project.origin),
      )
      main.append(row)
    }
  } else {
    main.append(
      el(
        'p',
        view === 'Today'
          ? 'No work fits yet. Check your available time.'
          : view === 'Calendar'
            ? 'No time reserved.'
            : 'No pending decisions.',
      ),
    )
  }
}
reset()
