/* Optional Chrome smoke test. Uses a temporary SQLite DB and a virtual authenticator. */
const assert = require('node:assert/strict');
const { spawn, spawnSync } = require('node:child_process');
const { randomBytes } = require('node:crypto');
const { mkdtempSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join, resolve } = require('node:path');
const { setTimeout: delay } = require('node:timers/promises');
const { chromium } = require('playwright');

const root = resolve(__dirname, '..');
const python = process.env.APP_PYTHON || join(root, '.venv', 'bin', 'python');
const browserExecutable = process.env.CHROME_EXECUTABLE_PATH ||
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';
const origin = 'http://localhost:8001';

async function main() {
  const work = mkdtempSync(join(tmpdir(), 'secureshop-browser-'));
  const env = {
    ...process.env,
    SECURESHOP_DB: join(work, 'demo.sqlite'),
    SECURESHOP_PORT: '8001',
    SECURESHOP_HOST: '127.0.0.1',
    SECURESHOP_PUBLIC_ORIGIN: origin,
    SECURESHOP_HTTPS: '0',
    SECURESHOP_SMTP_USER: '',
    SECURESHOP_SMTP_PASS: '',
    SECURESHOP_ADMIN_EMAIL: '',
    SECURESHOP_ADMIN_PASSWORD: '',
    SECURESHOP_RISK_GATE_ENFORCE: '1',
    SECURESHOP_SAML_ENABLED: '0',
  };
  let server;
  let browser;
  let serverLog = '';
  const navigation = [];
  try {
    const seed = spawnSync(python, ['scripts/seed_demo.py'], { cwd: root, env, encoding: 'utf8' });
    assert.equal(seed.status, 0, 'Synthetic account provisioning failed');
    const admin = seed.stdout.match(/^admin@demo\.test (\S+)$/m)?.[1];
    assert.ok(admin, 'Missing generated admin fixture');
    server = spawn(python, ['app.py'], { cwd: root, env, stdio: ['ignore', 'pipe', 'pipe'] });
    server.stdout.on('data', chunk => { serverLog += chunk.toString(); });
    server.stderr.resume();
    for (let tries = 0; !serverLog.includes('SecureShop running at') && tries < 50; tries++) {
      await delay(100);
      assert.equal(server.exitCode, null, 'Start a run with port 8001 free');
    }
    assert.match(serverLog, /SecureShop running at/);

    browser = await chromium.launch({ executablePath: browserExecutable, args: ['--no-proxy-server'] });
    console.log('Chrome version ' + browser.version());
    const context = await browser.newContext({
      viewport: { width: 1440, height: 960 },
      geolocation: { latitude: 30.0444, longitude: 31.2357 },
      permissions: ['geolocation'],
    });
    context.on('response', response => {
      const url = new URL(response.url());
      if (url.origin === origin && (response.request().isNavigationRequest() || url.pathname.startsWith('/passkey/'))) {
        navigation.push(response.request().method() + ' ' + url.pathname + ' ' + response.status());
      }
    });
    const page = await context.newPage();
    const cdp = await context.newCDPSession(page);
    await cdp.send('WebAuthn.enable');
    await cdp.send('WebAuthn.addVirtualAuthenticator', {
      options: {
        protocol: 'ctap2', transport: 'usb', hasResidentKey: true, hasUserVerification: true,
        isUserVerified: true, automaticPresenceSimulation: true,
      },
    });

    await page.goto(origin);
    await page.getByRole('link', { name: 'Spanish Latte', exact: true }).click();
    await page.getByRole('heading', { name: 'Spanish Latte', exact: true }).waitFor();
    console.log('PASS desktop catalogue and product navigation');
    await page.goto(origin + '/register');
    await page.locator('input[name=name]').fill('Browser Fixture');
    await page.locator('input[name=email]').fill('browser@example.test');
    const password = randomBytes(18).toString('base64url');
    await page.locator('input[name=password]').fill(password);
    await page.getByRole('button', { name: 'Create account' }).click();
    await page.getByRole('heading', { name: 'Registration submitted' }).waitFor();
    const confirmation = serverLog.match(/http:\/\/localhost:8001\/confirm\?token=[\w-]+/)?.[0];
    assert.ok(confirmation, 'Expected a confirmation URL in the disposable dev outbox');
    await page.goto(confirmation);
    await page.getByRole('heading', { name: 'Account confirmed' }).waitFor();
    console.log('PASS registration and confirmation in Chrome');

    async function login(email, credential) {
      await page.goto(origin + '/login');
      await page.locator('input[name=email]').fill(email);
      await page.locator('input[name=password]').fill(credential);
      const [response] = await Promise.all([
        page.waitForResponse(result =>
          new URL(result.url()).pathname === '/login' && result.request().method() === 'POST'),
        page.getByRole('button', { name: 'Login', exact: true }).click(),
      ]);
      assert.equal(response.status(), 303, 'Expected the primary login request to redirect');
    }
    await login('browser@example.test', password);
    await page.getByRole('heading', { name: 'My account' }).waitFor();
    assert.equal((await page.goto(origin + '/admin')).status(), 403);
    await page.goto(origin + '/product/1');
    await page.getByRole('button', { name: /Add to cart/ }).click();
    await page.getByRole('link', { name: 'Checkout' }).click();
    await page.locator('input[name=coupon]').fill('DEMO10');
    await page.getByRole('button', { name: 'Pay with store credit' }).click();
    await page.getByText(/Order confirmed!/).waitFor();
    console.log('PASS customer access boundary, cart, coupon and checkout');

    await page.goto(origin + '/security');
    await page.locator('#passkey-register-form input[name=password]').fill(password);
    await page.getByRole('button', { name: 'Register this device passkey' }).click();
    await page.getByRole('status').getByText(/Passkey registered successfully/).waitFor();
    await page.getByRole('button', { name: 'Log out' }).click();
    await login('browser@example.test', password);
    await page.getByRole('heading', { name: 'Passkey verification' }).waitFor();
    await page.getByRole('button', { name: 'Verify passkey and finish login' }).click();
    await page.getByRole('heading', { name: 'My account' }).waitFor({ timeout: 15_000 });
    console.log('PASS Chrome localhost:8001 passkey enrollment and verified login with virtual authenticator');
    await page.getByRole('button', { name: 'Log out' }).click();

    await login('admin@demo.test', admin);
    await page.goto(origin + '/admin/authorization');
    await page.getByRole('heading', { name: 'Authorization lab' }).waitFor();
    const recipe = page.getByRole('heading', { name: 'Manager shares a seasonal recipe with a barista' }).locator('..');
    await recipe.getByRole('button').click();
    await page.getByText('Read access saved for the selected café record.').waitFor();
    await page.goto(origin + '/admin/audit');
    await page.getByText('authorization_demo_share', { exact: true }).waitFor();
    console.log('PASS Admin authorization lab and audit entry');

    const mobile = await browser.newContext({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
    const smallPage = await mobile.newPage();
    await smallPage.goto(origin);
    assert.ok(await smallPage.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
              'Catalogue content overflows the mobile viewport');
    await smallPage.getByRole('link', { name: 'Log in' }).click();
    await smallPage.getByRole('heading', { name: 'Login' }).waitFor();
    console.log('PASS 390px viewport catalogue and login navigation');
  } catch (error) {
    console.error('Recent same-origin requests: ' + navigation.slice(-12).join(', '));
    throw error;
  } finally {
    if (browser) await browser.close();
    if (server?.exitCode === null) {
      server.kill();
      await new Promise(resolve => server.once('close', resolve));
    }
    rmSync(work, { recursive: true, force: true });
  }
}

main().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
