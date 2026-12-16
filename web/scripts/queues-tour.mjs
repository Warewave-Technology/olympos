// Screenshots of the Queues pages for docs/queues.md, from the kind lab (test/e2e) with a NATS cluster annotated
// olympos.io/queue: nats and collected at least a few minutes (for 07–09, with findings and an open alert). Usage:
//   OLYMPOS_URL=http://127.0.0.1:28080 node scripts/queues-tour.mjs
// Needs Chrome (or CHROME=/path/to/chrome) and a server built with the dev tag (the dev sign-in).
import { mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const OUT = join(ROOT, 'docs', 'images');
const URL = process.env.OLYMPOS_URL ?? 'http://127.0.0.1:28080';
const STREAM = process.env.QUEUES_STREAM ?? 'ORDERS';
const ACCOUNT = process.env.QUEUES_ACCOUNT ?? 'APP';
const CONSUMER = process.env.QUEUES_CONSUMER ?? 'orders-worker';
const SUBJECT = process.env.QUEUES_SUBJECT ?? 'orders.created.eu';

mkdirSync(OUT, { recursive: true });
const browser = await chromium.launch(process.env.CHROME ? { executablePath: process.env.CHROME } : { channel: 'chrome' });
const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, colorScheme: 'dark', timezoneId: 'UTC', locale: 'en-US' });
const page = await ctx.newPage();
await page.goto(`${URL}/auth/dev-login?oid=00000000-0000-0000-0000-00000000ad01&name=${encodeURIComponent('Lab Admin')}`);
await page.waitForLoadState('networkidle');

async function settle() {
  await page.waitForLoadState('networkidle');
  await page
    .getByText(/^Loading\b/)
    .first()
    .waitFor({ state: 'detached', timeout: 60_000 })
    .catch(() => {});
  await page.waitForTimeout(500);
}

async function shot(name, full = false) {
  await settle();
  // A long page: a window as tall as the page, so the sidebar runs down with it.
  const size = page.viewportSize();
  if (full) await page.setViewportSize({ width: size.width, height: Math.max(size.height, await page.evaluate(() => document.documentElement.scrollHeight)) });
  await page.waitForTimeout(300);
  await page.screenshot({ path: join(OUT, `${name}.png`), animations: 'disabled' });
  await page.setViewportSize(size);
  console.log(`  ${name}.png`);
}

await page.goto(`${URL}/queues`);
await shot('queues-01-overview');

const href = await page.locator('table[aria-label="NATS clusters"] a[href^="/queues/"]').first().getAttribute('href');
const base = `${URL}${href}`;

await page.goto(base);
await shot('queues-02-cluster', true);

await page.goto(`${base}?tab=streams`);
await shot('queues-03-streams');

await page.goto(`${base}?tab=streams&stream=${encodeURIComponent(STREAM)}&account=${encodeURIComponent(ACCOUNT)}&consumer=${encodeURIComponent(CONSUMER)}`);
await page.getByRole('img', { name: /Pending and ack pending/ }).waitFor({ timeout: 30_000 });
await shot('queues-04-stream', true);

await page.goto(`${base}?tab=connections`);
await settle();
await page.getByRole('textbox', { name: 'Subject' }).fill(SUBJECT);
await page.getByRole('button', { name: 'Look up' }).click();
await page.getByRole('table', { name: 'Who receives the subject' }).waitFor({ timeout: 30_000 });
await shot('queues-05-connections', true);

await page.goto(`${base}?tab=consumers`);
await shot('queues-06-consumers');

// Q4: Needs attention on the cluster's Overview, the Alerts tab, and the default alerts of Settings › Queues.
await page.goto(base);
await settle();
await page.getByRole('region', { name: 'Needs attention' }).scrollIntoViewIfNeeded();
await page.getByRole('region', { name: 'Needs attention' }).screenshot({ path: join(OUT, 'queues-07-needs-attention.png'), animations: 'disabled' });
console.log('  queues-07-needs-attention.png');

await page.goto(`${base}?tab=alerts`);
await page.getByRole('table', { name: 'Alert settings' }).waitFor({ timeout: 30_000 });
await shot('queues-08-alerts', true);

await page.goto(`${URL}/settings/queues`);
await page.getByRole('table', { name: 'Default alerts' }).waitFor({ timeout: 30_000 });
await settle();
const alerts = page.getByRole('region', { name: 'Default alerts' });
await alerts.scrollIntoViewIfNeeded();
await alerts.screenshot({ path: join(OUT, 'queues-09-settings-alerts.png'), animations: 'disabled' });
console.log('  queues-09-settings-alerts.png');

await browser.close();
