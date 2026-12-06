#!/usr/bin/env node
// Real-browser verification of Rampart's rendered login/account/passkey flows.
// Uses a Chromium WebAuthn virtual authenticator through CDP, so no human touch is needed.

import { chromium } from 'playwright-core';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const evidencePath = process.env.BROWSERPROBE_OUT || path.resolve(here, '..', 'browserprobe.json');
const base = (process.env.RAMPART_BASE || 'http://localhost:8080').replace(/\/$/, '');
const realm = process.env.RAMPART_REALM || 'demo';
const username = process.env.RAMPART_USER || 'alice';
const password = process.env.RAMPART_PASSWORD || 'scan-password-not-real';
const passkeyName = process.env.RAMPART_PASSKEY_NAME || 'Scanlab browser';
const headless = process.env.BROWSERPROBE_HEADED !== '1';

const results = [];
const consoleMessages = [];
const badResponses = [];
let browser;
let page;
let failed = false;

function b64url(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function record(name, ok, detail = '') {
  results.push({ name, ok, detail, at: new Date().toISOString() });
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? ` — ${detail}` : ''}`);
}

async function step(name, fn) {
  try {
    const detail = await fn();
    record(name, true, detail || '');
  } catch (e) {
    failed = true;
    record(name, false, e && e.message ? e.message.split('\n')[0] : String(e));
    throw e;
  }
}

function executableCandidates() {
  if (process.env.CHROME_PATH) return [process.env.CHROME_PATH];
  if (process.platform === 'win32') {
    const roots = [process.env.PROGRAMFILES, process.env['PROGRAMFILES(X86)'], process.env.LOCALAPPDATA].filter(Boolean);
    return roots.flatMap((r) => [
      path.join(r, 'Google', 'Chrome', 'Application', 'chrome.exe'),
      path.join(r, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
    ]);
  }
  if (process.platform === 'darwin') {
    return [
      '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
      '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
      '/Applications/Chromium.app/Contents/MacOS/Chromium',
    ];
  }
  return ['/usr/bin/google-chrome', '/usr/bin/google-chrome-stable', '/usr/bin/chromium', '/usr/bin/chromium-browser', '/usr/bin/microsoft-edge'];
}

async function launchBrowser() {
  const args = ['--disable-features=TranslateUI'];
  try {
    return await chromium.launch({ channel: 'chrome', headless, args });
  } catch (_) {
    // fall through to explicit paths; playwright-core does not download browsers itself
  }
  for (const executablePath of executableCandidates()) {
    if (!fs.existsSync(executablePath)) continue;
    try {
      return await chromium.launch({ executablePath, headless, args });
    } catch (_) {
      // try the next installed Chromium-family browser
    }
  }
  throw new Error('no Chromium-family browser found; install Chrome/Edge or set CHROME_PATH');
}

function oidcUrl(state, challenge) {
  const u = new URL(`${base}/realms/${encodeURIComponent(realm)}/protocol/openid-connect/auth`);
  u.searchParams.set('response_type', 'code');
  u.searchParams.set('client_id', 'web');
  u.searchParams.set('redirect_uri', 'http://localhost:3000/cb');
  u.searchParams.set('scope', 'openid profile');
  u.searchParams.set('state', state);
  u.searchParams.set('code_challenge', challenge);
  u.searchParams.set('code_challenge_method', 'S256');
  return u;
}

function summarizeCallback(url, expectedState) {
  const u = new URL(url);
  const code = u.searchParams.get('code');
  const state = u.searchParams.get('state');
  const err = u.searchParams.get('error');
  if (err) throw new Error(`authorization returned error=${err}`);
  if (!code) throw new Error('callback has no authorization code');
  if (state !== expectedState) throw new Error('callback state does not match');
  return `client callback reached with code (${code.length} chars) and matching state`;
}

async function writeEvidence(extra = {}) {
  const doc = {
    tool: 'rampart browserprobe',
    generated_at: new Date().toISOString(),
    base,
    realm,
    browser: extra.browser || null,
    headless,
    ok: !failed && results.length > 0 && results.every((r) => r.ok),
    checks: results,
    console_messages: consoleMessages,
    error_responses: badResponses,
    notes: [
      'Chromium is driven through Playwright; WebAuthn is answered by Chrome\'s virtual authenticator over CDP.',
      'The external OIDC client callback localhost:3000 is intercepted in the browser context and fulfilled locally so the redirect target can be verified without running a client application.',
      'Authorization codes, cookies, and credential material are intentionally not written to this evidence file.',
    ],
    ...extra,
  };
  fs.mkdirSync(path.dirname(evidencePath), { recursive: true });
  fs.writeFileSync(evidencePath, JSON.stringify(doc, null, 2) + '\n');
}

async function main() {
  const verifier = b64url(crypto.randomBytes(32));
  const challenge = b64url(crypto.createHash('sha256').update(verifier).digest());
  const state = b64url(crypto.randomBytes(18));
  const authUrl = oidcUrl(state, challenge);
  let browserVersion = 'unknown';

  await step('launch Chromium-family browser', async () => {
    browser = await launchBrowser();
    browserVersion = browser.version();
    return browserVersion;
  });

  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  page = await context.newPage();
  page.on('console', (msg) => {
    const entry = { type: msg.type(), text: msg.text() };
    consoleMessages.push(entry);
    if (msg.type() === 'error') failed = true;
  });
  page.on('pageerror', (err) => {
    failed = true;
    consoleMessages.push({ type: 'pageerror', text: err.message });
  });
  page.on('response', (response) => {
    if (response.url().startsWith(base) && response.status() >= 400) {
      badResponses.push({ url: new URL(response.url()).pathname, status: response.status() });
    }
  });

  await context.route('http://localhost:3000/cb*', (route) => route.fulfill({
    status: 200,
    contentType: 'text/plain; charset=utf-8',
    body: 'OIDC client callback reached by browser probe\n',
  }));

  const client = await context.newCDPSession(page);
  let authenticatorId = '';
  await step('enable Chrome WebAuthn virtual authenticator', async () => {
    await client.send('WebAuthn.enable', { enableUI: false });
    const out = await client.send('WebAuthn.addVirtualAuthenticator', {
      options: {
        protocol: 'ctap2',
        transport: 'internal',
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      },
    });
    authenticatorId = out.authenticatorId;
    return `authenticator ${authenticatorId.slice(0, 8)}…`;
  });

  await step('render OIDC login page and passkey script', async () => {
    await page.goto(authUrl.toString(), { waitUntil: 'load' });
    await page.locator('h1', { hasText: 'Sign in' }).waitFor();
    await page.locator('#pk-login').waitFor({ state: 'visible', timeout: 10000 });
    const font = await page.evaluate(() => getComputedStyle(document.body).fontFamily);
    if (/times/i.test(font)) throw new Error(`inline stylesheet appears blocked (font: ${font})`);
    return `passkey button visible; stylesheet applied (${font.split(',')[0]})`;
  });

  await step('sign in to the account page with password and CSRF-bound form', async () => {
    await page.goto(`${base}/realms/${encodeURIComponent(realm)}/account`, { waitUntil: 'load' });
    await page.fill('#u', username);
    await page.fill('#p', password);
    const posted = page.waitForResponse((r) => r.request().method() === 'POST' && r.url().endsWith(`/realms/${realm}/account`), { timeout: 10000 });
    await page.click('button[type=submit]');
    const response = await posted;
    if (![200, 303].includes(response.status())) throw new Error(`account login POST returned ${response.status()}`);
    await page.waitForLoadState('load');
    await page.locator('#add-passkey').waitFor({ state: 'visible', timeout: 10000 });
    return `HTTP ${response.status()}, account controls rendered`;
  });

  await step('register a passkey through navigator.credentials.create', async () => {
    await page.fill('#pk-name', passkeyName);
    const reloaded = page.waitForNavigation({ waitUntil: 'load', timeout: 15000 });
    await page.click('#add-passkey');
    await reloaded;
    await page.locator('ul.keys li', { hasText: passkeyName }).waitFor({ timeout: 10000 });
    const { credentials } = await client.send('WebAuthn.getCredentials', { authenticatorId });
    if (!credentials.length) throw new Error('virtual authenticator has no stored credential');
    return `credential stored in browser authenticator; shown as "${passkeyName}"`;
  });

  await step('sign out before testing passkey login', async () => {
    const nav = page.waitForNavigation({ waitUntil: 'load', timeout: 10000 });
    await page.click('text=Sign out');
    await nav;
    await page.goto(`${base}/realms/${encodeURIComponent(realm)}/account`, { waitUntil: 'load' });
    await page.locator('#p').waitFor({ state: 'visible' });
    return 'session cookie cleared by logout';
  });

  await step('complete OIDC authorization with navigator.credentials.get', async () => {
    await page.goto(authUrl.toString(), { waitUntil: 'load' });
    await page.locator('#pk-login').waitFor({ state: 'visible', timeout: 10000 });
    await page.fill('#u', username);
    await page.click('#pk-login');
    await page.waitForURL((url) => url.origin === 'http://localhost:3000' && url.pathname === '/cb', { timeout: 15000 });
    await page.waitForLoadState('load');
    return summarizeCallback(page.url(), state);
  });

  await step('no browser console errors or unexpected HTTP errors', async () => {
    const errors = consoleMessages.filter((m) => ['error', 'pageerror'].includes(m.type));
    if (errors.length) throw new Error(errors[0].text.slice(0, 180));
    const unexpected = badResponses.filter((r) => r.status >= 400);
    if (unexpected.length) throw new Error(`${unexpected[0].status} on ${unexpected[0].url}`);
    return `${consoleMessages.length} console messages, ${badResponses.length} HTTP >=400 responses`;
  });

  await writeEvidence({ browser: browserVersion });
}

try {
  await main();
} catch (e) {
  failed = true;
  try {
    if (page) await page.screenshot({ path: path.resolve(here, '..', 'browserprobe-failure.png'), fullPage: true });
  } catch (_) {}
  await writeEvidence({ browser: browser ? browser.version() : 'unknown', failure: e && e.message ? e.message : String(e) });
  process.exitCode = 1;
} finally {
  if (browser) await browser.close().catch(() => {});
}
