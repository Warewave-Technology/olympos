// Local accounts tour: switches the kind lab's server to local mode, creates the first admin with the
// server CLI, sets it up and signs in through the UI the way a new admin would, invites a user, and saves
// screenshots for docs/access.md and docs/install.md. Then it switches the lab back to entra mode.
//
//   ./test/e2e/run.sh                     # or env.sh: the lab with the server deployed
//   cd web && pnpm local-auth-tour        # writes ../docs/images/local-*.png
//
// Needs Google Chrome (or CHROME=/path/to/chrome) and the lab kubeconfig (test/e2e/.work/kubeconfig,
// KUBECONFIG to override). Lab values only; setup links, authenticator keys, QR codes and recovery codes are
// masked in the images.
import { execFileSync } from 'node:child_process';
import { createHmac, randomBytes } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright-core';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const URL = process.env.OLYMPOS_URL ?? 'http://127.0.0.1:28080';
const OUT = process.env.OUT ?? join(ROOT, 'docs', 'images');
const KUBECONFIG = process.env.KUBECONFIG ? resolve(process.env.KUBECONFIG) : join(ROOT, 'test', 'e2e', '.work', 'kubeconfig');
const run = (cmd, args) => execFileSync(cmd, args, { cwd: ROOT, env: { ...process.env, KUBECONFIG }, encoding: 'utf8' });
const cli = (...args) => run('kubectl', ['-n', 'olympos', 'exec', 'deploy/olympos', '--', '/olympos-server', ...args]);

async function setMode(mode) {
  run('helm', ['upgrade', 'olympos', 'deploy/helm/olympos-server', '-n', 'olympos', '--reuse-values', '--set', `olympos.auth.mode=${mode}`, '--wait', '--timeout', '5m']);
  run('kubectl', ['-n', 'olympos', 'rollout', 'status', 'deploy/olympos', '--timeout=180s']);
  for (let i = 0; i < 90; i++) {
    try {
      const r = await fetch(`${URL}/auth/mode`);
      if (r.ok && (await r.json()).mode === mode) return;
    } catch {
      /* the pod restarts */
    }
    await new Promise((r) => setTimeout(r, 2000));
  }
  throw new Error(`the lab server did not come up in ${mode} mode within 3 minutes`);
}

/** RFC 6238 code of a base32 key at offset steps from now. */
function totp(key, offset = 0) {
  const alpha = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const c of key.replace(/ /g, '').toUpperCase()) bits += alpha.indexOf(c).toString(2).padStart(5, '0');
  const secret = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000) + offset));
  const h = createHmac('sha1', secret).update(msg).digest();
  const o = h[h.length - 1] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}

/** Replaces what must not be in an image: links, keys, the QR code, recovery codes. */
async function mask(page) {
  await page.evaluate(() => {
    const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    for (let n = w.nextNode(); n; n = w.nextNode()) {
      n.nodeValue = n.nodeValue
        .replace(/#k=[A-Za-z0-9_-]{20,}/g, '#k=••••••••••••••••')
        .replace(/\b[A-Z2-7]{4}( [A-Z2-7]{4}){7}\b/g, 'XXXX XXXX XXXX XXXX XXXX XXXX XXXX XXXX')
        .replace(/\b[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}\b/g, 'XXXX-XXXX');
    }
    for (const img of document.querySelectorAll('img[alt^="QR code"]')) img.style.filter = 'blur(9px)';
  });
}

async function shot(page, name, target) {
  // The SPA keeps a few queries polling; settle for a quiet moment, not a fully idle network.
  await page.waitForLoadState('networkidle', { timeout: 5000 }).catch(() => {});
  await page.waitForTimeout(400);
  await mask(page);
  const file = join(OUT, `${name}.png`);
  await (target ?? page).screenshot({ path: file, animations: 'disabled' });
  console.log(`  ${name}.png`);
}

mkdirSync(OUT, { recursive: true });
const suffix = randomBytes(2).toString('hex');
const admin = { username: `yigit-${suffix}`, name: 'Yiğit Başalma', password: `lab admin passphrase ${suffix} olympos` };

console.log('switching the lab to local mode');
await setMode('local');
const browser = await chromium.launch(process.env.CHROME ? { executablePath: process.env.CHROME } : { channel: 'chrome' });
try {
  const out = cli('user', 'create', '--username', admin.username, '--display-name', admin.name, '--email', `yigit-${suffix}@contoso.com`, '--admin');
  const link = out.match(/https?:\/\/\S+\/setup#k=[A-Za-z0-9_-]+/)[0].replace(/^https?:\/\/[^/]+/, URL);
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, colorScheme: 'dark', timezoneId: 'UTC', locale: 'en-US' });
  const page = await ctx.newPage();

  // The setup flow behind the link.
  await page.goto(link);
  await page.getByLabel('New password').fill(admin.password);
  await shot(page, 'local-setup-password', page.locator('main'));
  await page.getByLabel('Repeat it').fill(admin.password);
  await page.getByRole('button', { name: 'Continue' }).click();
  await page.getByText("Can't scan? Enter this key:").waitFor();
  const key = (await page.locator('main .mono').filter({ hasText: /^[A-Z2-7]{4}( [A-Z2-7]{4})+$/ }).first().textContent()).trim();
  await shot(page, 'local-setup-authenticator', page.locator('main'));
  await page.getByLabel(/6-digit code/).fill(totp(key));
  await page.getByRole('button', { name: 'Verify and continue' }).click();
  await page.getByRole('heading', { name: 'Save your recovery codes' }).waitFor();
  await shot(page, 'local-setup-codes', page.locator('main'));
  await page.getByText('I stored these codes somewhere safe').click();
  await page.getByRole('button', { name: 'Finish' }).click();
  await page.getByText('Your account is ready.').waitFor();

  // Sign in with both steps.
  await page.goto(`${URL}/login`);
  await page.getByLabel('Username').fill(admin.username);
  await page.getByLabel('Password').fill(admin.password);
  await shot(page, 'local-login', page.locator('main'));
  await page.getByRole('button', { name: 'Continue' }).click();
  await page.getByRole('heading', { name: 'Two-step verification' }).waitFor();
  await page.getByLabel('Code').fill(totp(key, 1));
  await shot(page, 'local-login-mfa', page.locator('main'));
  await page.getByRole('button', { name: 'Verify' }).click();
  await page.waitForURL(`${URL}/`);

  // Invite a user; the link is shown once.
  await page.goto(`${URL}/settings/users`);
  await page.getByRole('button', { name: 'Invite user' }).click();
  const dlg = page.getByRole('dialog', { name: 'Invite user' });
  await dlg.getByLabel('Username').fill(`selin-${suffix}`);
  await dlg.getByLabel('Display name').fill('Selin Aksoy');
  await dlg.getByLabel(/Email/).fill(`selin-${suffix}@contoso.com`);
  await dlg.getByRole('button', { name: 'Create user' }).click();
  const done = page.getByRole('dialog', { name: 'User created' });
  await done.getByTestId('setup-link').waitFor();
  await shot(page, 'local-invite-link', done);
  await done.getByRole('button', { name: 'Done' }).click();
  await shot(page, 'local-settings-users');

  await page.goto(`${URL}/account`);
  await page.getByRole('heading', { name: 'Sessions' }).waitFor();
  await shot(page, 'local-account');
  await ctx.close();
} finally {
  await browser.close();
  console.log('switching the lab back to entra mode');
  await setMode('entra');
}
