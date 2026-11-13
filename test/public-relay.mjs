#!/usr/bin/env node
/**
 * Optional live-network check: publish the demo fixture, then rediscover it by
 * npub and by BCH address from public relays. Run only when network access is
 * available:
 *
 *   node test/public-relay.mjs
 */
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import process from 'node:process';
import {
  DEFAULT_RELAYS,
  discoverIdentity,
  publishEvent,
  verifyIdentityEvent,
} from '../src/core/index.js';

const RELAYS = process.env.RELAYS
  ? process.env.RELAYS.split(',').map((relay) => relay.trim()).filter(Boolean)
  : DEFAULT_RELAYS;

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

async function discoverWithRetry(query, attempts = 4) {
  let last;
  for (let attempt = 1; attempt <= attempts; attempt += 1) {
    last = await discoverIdentity(RELAYS, query, { maxWaitMs: 8000 });
    if (last.candidates?.some((candidate) => candidate.result.ok)) return last;
    if (attempt < attempts) await sleep(2000);
  }
  return last;
}

async function main() {
  await mkdir('evidence', { recursive: true });
  const event = JSON.parse(await readFile('fixtures/demo-event.json', 'utf8'));
  const localCheck = verifyIdentityEvent(event);
  if (!localCheck.ok) {
    console.error('Demo fixture is invalid locally; aborting public test.');
    process.exit(1);
  }
  console.log(`Demo identity: ${localCheck.identity.identityId}`);
  console.log(`Relays: ${RELAYS.join(', ')}\n`);

  const publish = await publishEvent(event, RELAYS, { timeoutMs: 12000 });
  console.log('Publish results:');
  for (const result of publish.results) {
    console.log(`  ${result.ok ? 'accepted' : 'failed  '} ${result.relay}  ${result.message}`);
  }

  const byNpub = await discoverWithRetry(localCheck.identity.npub);
  const byAddress = await discoverWithRetry(localCheck.identity.bchAddress);
  const npubValid = byNpub.candidates?.map((candidate) => ({
    eventId: candidate.event.id,
    ok: candidate.result.ok,
    errors: candidate.result.errors,
  })) || [];
  const addressValid = byAddress.candidates?.map((candidate) => ({
    eventId: candidate.event.id,
    ok: candidate.result.ok,
    errors: candidate.result.errors,
  })) || [];

  console.log(`\nDiscovery by npub: ${npubValid.length} candidate(s), valid=${npubValid.some((item) => item.ok)}`);
  console.log(`Discovery by address: ${addressValid.length} candidate(s), valid=${addressValid.some((item) => item.ok)}`);

  const report = {
    generatedAt: new Date().toISOString(),
    eventId: event.id,
    npub: localCheck.identity.npub,
    bchAddress: localCheck.identity.bchAddress,
    relays: RELAYS,
    publish,
    discovery: {
      byNpub: { candidates: npubValid, errors: byNpub.errors, relays: byNpub.relays },
      byAddress: { candidates: addressValid, errors: byAddress.errors, relays: byAddress.relays },
    },
    ok: publish.accepted > 0 && npubValid.some((item) => item.ok) && addressValid.some((item) => item.ok),
  };
  await writeFile('evidence/public-relay-report.json', `${JSON.stringify(report, null, 2)}\n`);
  console.log('\nReport: evidence/public-relay-report.json');
  process.exitCode = report.ok ? 0 : 1;
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
