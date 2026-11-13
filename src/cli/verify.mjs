#!/usr/bin/env node
/**
 * Independent verifier CLI.
 *
 *   node src/cli/verify.mjs --event fixtures/demo-event.json
 *   node src/cli/verify.mjs --npub npub1… --relay wss://relay.damus.io
 *   node src/cli/verify.mjs --address bitcoincash:q… --relay wss://nos.lol
 *   node src/cli/verify.mjs --id <event-id> --relay wss://relay.primal.net
 *
 * Exits 0 when at least one identity verifies, 1 otherwise.
 */
import { readFile } from 'node:fs/promises';
import process from 'node:process';
import {
  DEFAULT_RELAYS,
  discoverIdentity,
  verifyIdentityJson,
} from '../core/index.js';

function usage() {
  console.log(`BCH x Nostr identity verifier

Usage:
  node src/cli/verify.mjs --event <file|-> [--json]
  node src/cli/verify.mjs (--npub <npub> | --address <cashaddr> | --id <event-id>)
                            [--relay <wss://…>]... [--json]

Options:
  --event <file>     Verify a kind-30078 event JSON file ("-" reads stdin)
  --npub <npub>      Discover and verify the latest identity for a Nostr key
  --address <addr>   Discover and verify identities that claim a BCH address
  --id <event-id>    Fetch and verify one event by ID
  --relay <url>      Relay to query (repeatable; defaults to public relays)
  --json             Machine-readable output
  --no-color         Disable ANSI colors
  --help             Show this help

Exit status: 0 if a valid identity was found, 1 otherwise.`);
}

function parseArgs(argv) {
  const options = {
    event: null,
    npub: null,
    address: null,
    id: null,
    relays: [],
    json: false,
    color: process.stdout.isTTY,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') options.help = true;
    else if (arg === '--json') options.json = true;
    else if (arg === '--no-color') options.color = false;
    else if (arg === '--event') options.event = argv[++i];
    else if (arg === '--npub') options.npub = argv[++i];
    else if (arg === '--address') options.address = argv[++i];
    else if (arg === '--id') options.id = argv[++i];
    else if (arg === '--relay') options.relays.push(argv[++i]);
    else if (arg.startsWith('--')) throw new Error(`Unknown option: ${arg}`);
    else throw new Error(`Unexpected argument: ${arg}`);
  }
  return options;
}

const color = (enabled, code, text) => enabled ? `\u001b[${code}m${text}\u001b[0m` : text;
const green = (ok, text) => color(ok, '32', text);
const red = (ok, text) => color(ok, '31', text);
const dim = (ok, text) => color(ok, '2', text);
const bold = (ok, text) => color(ok, '1', text);

function printResult(result, { useColor = true } = {}) {
  const ok = result.ok;
  console.log('');
  console.log(`${ok ? green(useColor, '✓ VALID') : red(useColor, '✗ INVALID')}  BCH x Nostr identity`);
  if (result.identity) {
    const id = result.identity;
    console.log(`  identity   ${id.identityId}`);
    console.log(`  Nostr      ${id.npub}`);
    console.log(`  BCH        ${id.bchAddress}`);
    console.log(`  network    ${id.network}`);
    console.log(`  event      ${id.eventId}`);
    console.log(`  created    ${id.createdAtIso}`);
    if (id.displayName) console.log(`  name       ${id.displayName}`);
  }
  console.log('');
  for (const check of result.checks || []) {
    const mark = check.ok ? green(useColor, '✓') : red(useColor, '✗');
    console.log(`  ${mark} ${check.label}${check.detail ? dim(useColor, `  — ${check.detail}`) : ''}`);
  }
  if (result.errors?.length) {
    console.log('');
    for (const error of result.errors) console.log(`  ${red(useColor, '!')} ${error}`);
  }
  if (result.warnings?.length) {
    console.log('');
    for (const warning of result.warnings) console.log(`  ${color(useColor, '33', '△')} ${warning}`);
  }
}

async function readStdin() {
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(chunk);
  return Buffer.concat(chunks).toString('utf8');
}

async function main() {
  const options = parseArgs(process.argv.slice(2));
  if (options.help) {
    usage();
    return 0;
  }
  const relays = options.relays.length ? options.relays : DEFAULT_RELAYS;

  if (options.event) {
    const text = options.event === '-' ? await readStdin() : await readFile(options.event, 'utf8');
    const result = verifyIdentityJson(text);
    if (options.json) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      printResult(result, { useColor: options.color });
    }
    return result.ok ? 0 : 1;
  }

  const query = options.npub || options.address || options.id;
  if (!query) {
    usage();
    return 2;
  }
  const lookup = options.npub ? options.npub
    : options.address ? options.address
      : `bchnostr:v1:${options.id}`;
  if (!options.json) {
    console.log(bold(options.color, `Discovering ${lookup}`));
    console.log(dim(options.color, `Relays: ${relays.join(', ')}`));
  }
  const discovery = await discoverIdentity(relays, lookup);
  const candidates = discovery.candidates || [];
  if (options.json) {
    console.log(JSON.stringify({
      query: discovery.query,
      relayStatus: discovery.relays,
      errors: discovery.errors,
      candidates,
      valid: candidates.filter((candidate) => candidate.result.ok).length,
    }, null, 2));
    return candidates.some((candidate) => candidate.result.ok) ? 0 : 1;
  }
  if (!candidates.length) {
    console.log(red(options.color, 'No identity events found.'));
    for (const error of discovery.errors) console.log(`  ${error}`);
    return 1;
  }
  for (const [index, candidate] of candidates.entries()) {
    if (index > 0) console.log(dim(options.color, `\n${'─'.repeat(72)}\n`));
    printResult(candidate.result, { useColor: options.color });
  }
  const valid = candidates.filter((candidate) => candidate.result.ok).length;
  console.log('');
  console.log(`Found ${candidates.length} candidate(s), ${valid} valid.`);
  return valid > 0 ? 0 : 1;
}

main()
  .then((code) => process.exit(code))
  .catch((error) => {
    console.error(`Error: ${error instanceof Error ? error.message : String(error)}`);
    process.exit(3);
  });
