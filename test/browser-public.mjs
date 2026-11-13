#!/usr/bin/env node
/**
 * Optional public-network browser smoke test: discover the published demo
 * identity by npub and by BCH address through the real UI, then verify it.
 *
 *   node test/browser-public.mjs
 */
import { mkdir, writeFile } from 'node:fs/promises';
import { chromium } from 'playwright-core';
import { startServer } from './serve.mjs';
import { findChromium } from './chrome.mjs';

const CHROME = await findChromium();
const NPUB = 'npub1sqtll80287sc7d78lax3x474v3ywk02rwgl5wjx2wmsx6rkucl9s0er9zr';
const ADDRESS = 'bitcoincash:qp4ysq9s2ljclr4tpzzwserqndl0hu2xxvfc2tmasn';

async function main() {
  await mkdir('evidence', { recursive: true });
  const server = await startServer({ port: 0 });
  const browser = await chromium.launch({ headless: true, executablePath: CHROME, args: ['--no-sandbox'] });
  const page = await browser.newPage({ viewport: { width: 1440, height: 1180 } });
  const errors = [];
  page.on('pageerror', (error) => errors.push(`pageerror: ${error.message}`));
  page.on('console', (message) => {
    if (message.type() === 'error') errors.push(`console: ${message.text()}`);
  });

  try {
    await page.goto(server.url, { waitUntil: 'networkidle' });
    await page.click('[data-tab="discover"]');

    await page.fill('#discoverQuery', NPUB);
    await page.click('#discoverButton');
    await page.waitForSelector('#discoverResults .result-item', { timeout: 60000 });
    const npubStatus = await page.locator('#discoverStatus').textContent();
    const npubBadge = await page.locator('#discoverResults .badge').first().textContent();
    const npubName = await page.locator('#discoverResults h4').first().textContent();

    await page.evaluate(() => {
      document.documentElement.classList.add('screenshot-mode');
      window.scrollTo(0, 0);
    });
    await page.waitForTimeout(200);
    await page.screenshot({ path: 'evidence/08-public-discovery.png', fullPage: true });

    await page.click('[data-action="verify"]');
    await page.waitForSelector('[data-testid="verify-badge"]', { timeout: 15000 });
    const verifyBadge = await page.locator('[data-testid="verify-badge"]').textContent();
    const checkCount = await page.locator('#verifyResult .check').count();
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.waitForTimeout(200);
    await page.screenshot({ path: 'evidence/09-public-verification.png', fullPage: true });

    await page.click('[data-tab="discover"]');
    await page.fill('#discoverQuery', ADDRESS);
    await page.click('#discoverButton');
    await page.waitForSelector('#discoverResults .result-item', { timeout: 60000 });
    const addressStatus = await page.locator('#discoverStatus').textContent();
    const addressBadge = await page.locator('#discoverResults .badge').first().textContent();

    const report = {
      generatedAt: new Date().toISOString(),
      npub: NPUB,
      address: ADDRESS,
      discoveryByNpub: { status: npubStatus, badge: npubBadge, name: npubName },
      verification: { badge: verifyBadge, checks: checkCount },
      discoveryByAddress: { status: addressStatus, badge: addressBadge },
      consoleErrors: errors,
      ok: npubBadge.includes('verified')
        && verifyBadge.includes('valid')
        && addressBadge.includes('verified')
        && errors.length === 0,
    };
    await writeFile('evidence/public-browser-report.json', `${JSON.stringify(report, null, 2)}\n`);
    console.log(JSON.stringify(report, null, 2));
    process.exitCode = report.ok ? 0 : 1;
  } finally {
    await browser.close();
    await server.close();
  }
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
