import assert from 'node:assert/strict'
import { createRequire } from 'node:module'
import { resolve, join } from 'node:path'
import { web } from '../clients/human/web.mjs'
import { demo } from '../clients/human/demo.mjs'
const load = createRequire(
  resolve(process.env.HUMAN_TEST_LIB ?? 'qa/target/webtests', 'package.json'),
)
const { chromium } = load('playwright-core')
const { default: Axe } = load('@axe-core/playwright')
const browser = await chromium.launch({ channel: 'chrome' })
const fixture = await demo()
const service = await web(fixture.browser)
const context = await browser.newContext({
  viewport: { width: 1200, height: 820 },
})
const page = await context.newPage()
page.setDefaultTimeout(3000)
const click = (label) =>
  page.getByRole('button', { name: label, exact: true }).first().click()
const visible = (text) =>
  page.getByText(text, { exact: true }).first().waitFor()
const errors = []
page.on('pageerror', (e) => errors.push(e.message))
try {
  await page.goto(service.origin)
  await page.getByLabel('Pairing code').fill(service.pair())
  await click('Connect')
  await visible('Map the garden drainage')
  assert.equal(await page.evaluate(() => document.activeElement.id), 'main')
  await page.getByLabel('Outcome title').fill('Garden')
  await click('Inbox')
  assert.equal(await page.getByLabel('Outcome title').inputValue(), 'Garden')
  await page.getByLabel('Outcome title').fill('')
  for (const width of [1200, 375]) {
    await page.setViewportSize({ width, height: 820 })
    for (const name of ['Today', 'Projects', 'Inbox', 'Calendar']) {
      await click(name)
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
          fullPage: true,
        })
    }
  }
  await click('Today')
  await click('Why')
  await visible('assigned 255')
  await click('Start')
  await visible('Time reserved. See Calendar to finish or move it.')
  await click('Calendar')
  await click('Move 30 min')
  await visible('Time moved.')
  await click('Cancel')
  await visible('Time released.')
  await click('Inbox')
  await page.getByLabel('Outcome title').fill('Check drainage at the gate')
  await context.setOffline(true)
  await click('Capture')
  await visible('Disconnected')
  await context.setOffline(false)
  await click('Retry capture')
  await visible('Check drainage at the gate')
  await page.getByText('Review breakdown', { exact: true }).click()
  await click('Accept breakdown')
  await visible('Scoping complete. The outcome remains open.')
  await click('Approve')
  await visible('Approved. The layout agent may start.')
  await click('Today')
  await click('Later')
  await visible('Deferred for this session.')
  await click('Delegate')
  await visible('Delegation requested. No permissions changed.')
  await click('Start')
  await visible('Time reserved. See Calendar to finish or move it.')
  const shared = await fixture.chat({ method: 'snapshot' })
  assert.equal(shared.released, 1)
  assert.equal(shared.reservations.length, 2)
  await click('Calendar')
  await click('Complete')
  await visible('Task completed.')
  const samples = []
  for (let i = 0; i < 20; i++) {
    const before = performance.now()
    await fixture.chat({ method: 'snapshot' })
    samples.push(performance.now() - before)
  }
  samples.sort((a, b) => a - b)
  console.log(
    '20 MCP reads median ms',
    ((samples[9] + samples[10]) / 2).toFixed(2),
    'max',
    samples[19].toFixed(2),
  )
  fixture.revoke()
  await click('Refresh')
  await page.getByLabel('Pairing code').waitFor()
  assert.deepEqual(errors, [])
  console.log(
    'Interactive planner and two viewport accessibility checks passed',
  )
} finally {
  await browser.close()
  await fixture.close()
  await service.close()
}
