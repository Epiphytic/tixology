import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { join, resolve } from 'node:path'
import { web } from '../clients/human/web.mjs'
const load = createRequire(
  resolve(process.env.HUMAN_TEST_LIB ?? 'qa/target/webtests', 'package.json'),
)
const { chromium } = load('playwright-core')
const { default: Axe } = load('@axe-core/playwright')
const browser = await chromium.launch({ channel: 'chrome', headless: true })
const context = await browser.newContext({
  viewport: { width: 1140, height: 800 },
})
const page = await context.newPage()
page.setDefaultTimeout(3500)
const errors = []
page.on('pageerror', (e) => errors.push(e.message))
let active = true,
  stale = false
const title = '<img src=x onerror=alert(1)>'
const service = await web({
  authorized: () => active,
  call: async () => ({
    stale,
    projects: [
      { id: 'home', name: title, origin: 'https://one.test', owner: 'you' },
    ],
    tasks: [],
    reservations: [],
  }),
})
const click = (name) => page.getByRole('button', { name, exact: true }).click()
async function pair() {
  await page.goto(service.origin)
  await page.keyboard.press('Tab')
  assert.equal(
    await page.evaluate(() => document.activeElement.textContent),
    'Skip to workspace',
  )
  await page.keyboard.press('Tab')
  assert.equal(await page.evaluate(() => document.activeElement.id), 'code')
  await page.getByLabel('Pairing code').fill(service.pair())
  await click('Connect')
  await page.getByRole('heading', { name: 'Today' }).waitFor()
}
try {
  const code = service.pair()
  const post = (origin, token) =>
    fetch(service.origin + '/api', {
      method: 'POST',
      headers: { origin, 'Content-Type': 'application/json' },
      body: JSON.stringify({ method: 'pair', code: token }),
    })
  assert.equal((await post('https://evil.test', code)).status, 403)
  assert.equal((await post(service.origin, code)).status, 200)
  assert.equal((await post(service.origin, code)).status, 403)
  await pair()
  await click('Projects')
  await page.getByText(title, { exact: true }).first().waitFor()
  assert.equal(await page.locator('img').count(), 0)
  for (const width of [1140, 375]) {
    await page.setViewportSize({ width, height: 800 })
    for (const name of ['Today', 'Projects', 'Inbox', 'Calendar']) {
      await click(name)
      await page.getByRole('heading', { name, exact: true }).waitFor()
      assert.ok(
        await page.evaluate(
          () => document.documentElement.scrollWidth <= innerWidth,
        ),
      )
      const result = await new Axe({ page })
        .withTags(['wcag2a', 'wcag2aa', 'wcag21aa'])
        .analyze()
      assert.deepEqual(
        result.violations.map((v) => [v.id, v.nodes[0].target]),
        [],
      )
      if (process.env.HUMAN_SHOTS)
        await page.screenshot({
          path: join(process.env.HUMAN_SHOTS, name + width + '.png'),
        })
    }
  }
  stale = true
  await click('Refresh')
  await page.getByText(/stale/i).first().waitFor()
  await context.setOffline(true)
  await click('Refresh')
  await page.getByRole('heading', { name: 'Disconnected' }).waitFor()
  await context.setOffline(false)
  await page.locator('main').getByRole('button', { name: 'Refresh' }).click()
  await page.getByRole('heading', { name: 'Calendar' }).waitFor()
  await click('Sign out')
  await page.getByLabel('Pairing code').waitFor()
  stale = false
  await pair()
  active = false
  await click('Refresh')
  await page.getByLabel('Pairing code').waitFor()
  assert.deepEqual(errors, [])
  console.log(
    'Paired, isolated origin, revoked scope, safe text, mobile and desktop, axe passed',
  )
} finally {
  await browser.close()
  await service.close()
}
