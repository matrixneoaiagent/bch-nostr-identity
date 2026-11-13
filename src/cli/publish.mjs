#!/usr/bin/env node
/**
 * Publish an already-signed identity event to relays.
 *
 *   node src/cli/publish.mjs --event fixtures/demo-event.json
 *   node src/cli/publish.mjs --event fixtures/demo-event.json --relay ws://127.0.0.1:7799
 */
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import process from 'node:process';
import {
  DEFAULT_RELAYS,
  publishEvent,
  verifyIdentityJson,
} from '../core/index.js';

function parseArgs(argv) {
  const options = { event: null, relays: [], evidence: null };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--event') options.event = argv[++i];
    else if (arg === '--relay') options.relays.push(argv[++i]);
    else if (arg === '--evidence') options.evidence = argv[++i];
    else if (arg === '--help' || arg === '-h') options.help = true;
    else throw new Error(`Unknown argument: ${arg}`);
  }
  return options;
}

async function main() {
  const options = parseArgs(process.argv.slice(2));
  if (options.help || !options.event) {
    console.log('Usage: node src/cli/publish.mjs --event <file> [--relay <url>]... [--evidence <file>]');
    return options.help ? 0 : 2;
  }
  const text = await readFile(options.event, 'utf8');
  const verification = verifyIdentityJson(text);
  if (!verification.ok) {
    console.error('Refusing to publish an invalid identity event:');
    for (const error of verification.errors) console.error(`  - ${error}`);
    return 1;
  }
  const relays = options.relays.length ? options.relays : DEFAULT_RELAYS;
  console.log(`Verified ${verification.identity.identityId}`);
  console.log(`Publishing to ${relays.length} relay(s)…`);
  const result = await publishEvent(verification.event, relays, { timeoutMs: 10000 });
  for (const relay of result.results) {
    console.log(`  ${relay.ok ? 'accepted' : 'failed  '} ${relay.relay}  ${relay.message}`);
  }
  console.log(`${result.accepted}/${result.total} relays accepted.`);
  if (options.evidence) {
    await mkdir('evidence', { recursive: true });
    await writeFile(options.evidence, `${JSON.stringify({
      publishedAt: new Date().toISOString(),
      eventId: verification.event.id,
      result,
    }, null, 2)}\n`);
  }
  return result.accepted > 0 ? 0 : 1;
}

main()
  .then((code) => process.exit(code))
  .catch((error) => {
    console.error(`Error: ${error instanceof Error ? error.message : String(error)}`);
    process.exit(1);
  });
