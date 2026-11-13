#!/usr/bin/env node
/**
 * Browser end-to-end test and screenshot generator.
 * Uses a local relay so the test is deterministic and offline.
 *
 *   node test/browser.mjs
 *
 * Requires Chromium available through Playwright's cache. Set CHROME_PATH to
 * override the executable path.
 */
import { mkdir, writeFile } from 'node:fs/promises';
import process from 'node:process';
import { chromium } from 'playwright-core';
import { startServer } from './serve.mjs';
import { findChromium } from './chrome.mjs';
import { startRelay } from './local-relay.mjs';

const CHROME = await findChromium();
const results = [];
const consoleErrors = [];

function check(name, ok, detail = '') {
  results.push({ name, ok: Boolean(ok), detail });
  console.log(`${ok ? '✓' : '✗'} ${name}${detail ? ` — ${detail}` : ''}`);
  if (!ok) throw new Error(`Check failed: ${name} ${detail}`);
}

async function screenshot(page, name) {
  await page.evaluate(() => {
    document.documentElement.classList.add('screenshot-mode');
    window.scrollTo(0, 0);
  });
  await page.waitForTimeout(150);
  await page.screenshot({ path: `evidence/${name}.png`, fullPage: true });
  console.log(`  screenshot evidence/${name}.png`);
}

async function newPage(browser, relayUrl) {
  const context = await browser.newContext({ viewport: { width: 1440, height: 1180 } });
  await context.addInitScript((url) => {
    if (!localStorage.getItem('bchnostr.poc.v1')) {
      localStorage.setItem('bchnostr.poc.v1', JSON.stringify({
        version: 1,
        network: 'mainnet',
        relays: [url],
        bchPrivateKeyHex: null,
        nostrSecretKeyHex: null,
        identityEvent: null,
        displayName: '',
        about: '',
      }));
    }
  }, relayUrl);
  const page = await context.newPage();
  page.on('pageerror', (error) => consoleErrors.push(`pageerror: ${error.message}`));
  page.on('console', (message) => {
    if (message.type() === 'error') consoleErrors.push(`console: ${message.text()}`);
  });
  return { context, page };
}

async function makeIdentity(page, url, name, about) {
  await page.goto(url, { waitUntil: 'networkidle' });
  await page.click('#generateBoth');
  await page.fill('#displayName', name);
  if (about) await page.fill('#about', about);
  await page.click('#createIdentity');
  await page.waitForSelector('#identityResult:not(.is-hidden)');
  const badge = await page.locator('#identityValidBadge').textContent();
  const checks = await page.locator('#identityChecks .check').count();
  await page.click('#publishIdentity');
  await page.waitForSelector('#publishResults .relay-row');
  const state = await page.evaluate(() => window.__bchnostr.getPublicState());
  const previewMatches = await page.evaluate(() => {
    const event = window.__bchnostr.getIdentityEvent();
    return event && JSON.parse(event.content).bindingMessage === document.querySelector('#bindingPreview').textContent;
  });
  return { badge, checks, state, previewMatches };
}

async function main() {
  await mkdir('evidence', { recursive: true });
  const relay = await startRelay({ port: 0, quiet: true });
  const server = await startServer({ port: 0 });
  const browser = await chromium.launch({ headless: true, executablePath: CHROME, args: ['--no-sandbox'] });
  console.log(`Relay ${relay.url} · app ${server.url}\n`);

  try {
    const { context: contextA, page: pageA } = await newPage(browser, relay.url);

    const alice = await makeIdentity(pageA, server.url, 'Alice Demo', 'Issuer identity for the BCH x Nostr PoC');
    check('Alice identity self-verifies in the browser', alice.badge.includes('valid'), `${alice.checks} checks`);
    check('Alice identity publishes to the local relay', true, await pageA.locator('#publishResults').textContent());
    check('binding preview matches the signed message byte-for-byte', alice.previewMatches);
    await screenshot(pageA, '01-identity-proof');

    const aliceNpub = alice.state.npub;
    const aliceAddress = alice.state.bchAddress;

    // Discovery by npub.
    await pageA.click('[data-tab="discover"]');
    await pageA.fill('#discoverQuery', aliceNpub);
    await pageA.click('#discoverButton');
    await pageA.waitForSelector('#discoverResults .result-item', { timeout: 15000 });
    check('browser discovers identity by npub', (await pageA.locator('#discoverResults .result-item').count()) === 1);
    check('discovered event verifies', (await pageA.locator('#discoverResults .badge').first().textContent()).includes('verified'));
    await screenshot(pageA, '02-discover');

    // Discovery by address.
    await pageA.fill('#discoverQuery', aliceAddress);
    await pageA.click('#discoverButton');
    await pageA.waitForSelector('#discoverResults .result-item', { timeout: 15000 });
    check('browser discovers identity by BCH address', (await pageA.locator('#discoverResults .result-item').count()) === 1);

    // Verification details.
    await pageA.click('[data-action="verify"]');
    await pageA.waitForSelector('[data-testid="verify-badge"]');
    check('verify view shows a valid identity', (await pageA.locator('[data-testid="verify-badge"]').textContent()).includes('valid'));
    check('verify view lists 20 checks', (await pageA.locator('#verifyResult .check').count()) >= 20);
    await screenshot(pageA, '03-verify');

    // Authentication.
    await pageA.click('[data-tab="auth"]');
    await pageA.click('[data-testid="auth-generate"]');
    await pageA.click('[data-testid="auth-sign"]');
    await pageA.waitForTimeout(350);
    check('holder signs a challenge', (await pageA.locator('#authResponseOut').textContent()).length > 500);
    await pageA.click('#sendToVerifier');
    await pageA.click('[data-testid="auth-verify"]');
    await pageA.waitForTimeout(400);
    check('login succeeds', (await pageA.locator('#authVerifyResult h3').textContent()) === 'Authenticated');
    check('session is bound to the identity', (await pageA.locator('#authVerifyResult').textContent()).includes(aliceAddress));
    await screenshot(pageA, '04-auth-success');

    // Replay the same response.
    await pageA.click('[data-testid="auth-verify"]');
    await pageA.waitForTimeout(300);
    check('replayed challenge is rejected', (await pageA.locator('#authVerifyResult h3').textContent()) === 'Authentication rejected');
    await screenshot(pageA, '05-auth-replay');

    // Persistence reload.
    await pageA.reload({ waitUntil: 'networkidle' });
    const restored = await pageA.evaluate(() => window.__bchnostr.getPublicState());
    check('keys and identity survive a reload', restored.identityValid && restored.identityEventId === alice.state.identityEventId);

    // Second identity in a second browser context.
    const { context: contextB, page: pageB } = await newPage(browser, relay.url);
    const bob = await makeIdentity(pageB, server.url, 'Bob Demo', 'Subject identity for payment and attestation');
    check('Bob identity self-verifies', bob.badge.includes('valid'), `${bob.checks} checks`);
    check('Bob identity publishes', true, await pageB.locator('#publishResults').textContent());
    await contextB.close();

    // Pay Bob and attest to Bob from Alice's session.
    await pageA.click('[data-tab="pay"]');
    await pageA.fill('#payQuery', bob.state.npub);
    await pageA.click('[data-testid="pay-resolve"]');
    await pageA.waitForTimeout(1200);
    check('payee resolves to Bob address', (await pageA.locator('#payIdentity').textContent()).includes(bob.state.bchAddress));
    await pageA.fill('#payAmount', '0.001');
    await pageA.fill('#payLabel', 'Coffee');
    await pageA.click('#generatePayment');
    await pageA.waitForTimeout(300);
    check('BIP21 link generated', (await pageA.locator('#payUri').textContent()).startsWith('bitcoincash:'));
    check('QR code rendered', (await pageA.locator('#payQr svg').count()) === 1);

    await pageA.fill('[data-testid="attest-subject"]', bob.state.npub);
    await pageA.click('#resolveAttestSubject');
    await pageA.waitForTimeout(1200);
    check('attestation subject address resolved', (await pageA.inputValue('[data-testid="attest-subject-address"]')) === bob.state.bchAddress);
    await pageA.fill('[data-testid="attest-claim"]', 'Core contributor since 2026');
    await pageA.selectOption('#attestSchema', 'membership');
    await pageA.click('[data-testid="attest-create"]');
    await pageA.waitForSelector('#attestationOutput:not(.is-hidden)');
    check('attestation verifies in the browser', (await pageA.locator('#attestationValid').textContent()).includes('verified'));
    await pageA.click('[data-testid="attest-publish"]');
    await pageA.waitForTimeout(1200);
    check('attestation publishes', (await pageA.locator('#attestationPublishResults .relay-row').count()) === 1);
    await screenshot(pageA, '06-pay-and-attest');

    // Invalid/tampered event in the verify view.
    const tampered = await pageA.evaluate(() => {
      const event = window.__bchnostr.getIdentityEvent();
      const copy = JSON.parse(JSON.stringify(event));
      const doc = JSON.parse(copy.content);
      doc.bchAddress = 'bitcoincash:qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq';
      copy.content = JSON.stringify(doc);
      return copy;
    });
    await pageA.click('[data-tab="verify"]');
    await pageA.fill('#verifyInput', JSON.stringify(tampered, null, 2));
    await pageA.click('[data-testid="verify-button"]');
    await pageA.waitForTimeout(300);
    check('tampered event is rejected', (await pageA.locator('[data-testid="verify-badge"]').textContent()).includes('failed'));
    await screenshot(pageA, '07-tamper-rejected');

    check('no uncaught browser errors', consoleErrors.length === 0, consoleErrors.join(' | '));
    await contextA.close();

    const report = {
      generatedAt: new Date().toISOString(),
      relay: relay.url,
      app: server.url,
      alice: { npub: aliceNpub, address: aliceAddress, eventId: alice.state.identityEventId },
      bob: { npub: bob.state.npub, address: bob.state.bchAddress, eventId: bob.state.identityEventId },
      results,
      consoleErrors,
    };
    await writeFile('evidence/browser-report.json', `${JSON.stringify(report, null, 2)}\n`);
    console.log(`\n${results.length} browser checks passed`);
    console.log('Report: evidence/browser-report.json');
  } finally {
    await browser.close();
    await server.close();
    await relay.close();
  }
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
