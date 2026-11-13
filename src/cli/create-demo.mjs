#!/usr/bin/env node
/**
 * Create a throwaway demo identity. Private material is written OUTSIDE the
 * repository by default; only the public, signed event is written to fixtures/.
 *
 *   node src/cli/create-demo.mjs --publish
 *   node src/cli/create-demo.mjs --name "Alice" --about "Demo identity"
 */
import { mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { resolve, dirname, join, relative, isAbsolute } from 'node:path';
import process from 'node:process';
import {
  DEFAULT_RELAYS,
  createIdentity,
  generateBchKey,
  generateNostrKey,
  publishEvent,
  verifyIdentityEvent,
} from '../core/index.js';

const PROJECT_ROOT = resolve(dirname(new URL(import.meta.url).pathname), '../..');
const PRIVATE_DEFAULT = join(tmpdir(), 'bchnostr-demo-identity.json');

function parseArgs(argv) {
  const options = {
    name: 'BCH x Nostr Demo',
    about: 'Throwaway identity created for the BCH Blaze 2026 decentralized identity PoC.',
    publicOut: 'fixtures/demo-event.json',
    privateOut: PRIVATE_DEFAULT,
    publish: false,
    relays: [],
    createdAt: null,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--name') options.name = argv[++i];
    else if (arg === '--about') options.about = argv[++i];
    else if (arg === '--public-out') options.publicOut = argv[++i];
    else if (arg === '--private-out') options.privateOut = argv[++i];
    else if (arg === '--publish') options.publish = true;
    else if (arg === '--relay') options.relays.push(argv[++i]);
    else if (arg === '--created-at') options.createdAt = Number(argv[++i]);
    else if (arg === '--help' || arg === '-h') options.help = true;
    else throw new Error(`Unknown argument: ${arg}`);
  }
  return options;
}

function ensureOutsideProject(path) {
  const absolute = resolve(path);
  const rel = relative(PROJECT_ROOT, absolute);
  if (rel && !rel.startsWith('..') && !isAbsolute(rel)) {
    throw new Error(`Refusing to write private key material inside the project: ${absolute}`);
  }
  return absolute;
}

function usage() {
  console.log(`Create a demo BCH x Nostr identity

  node src/cli/create-demo.mjs [--name <name>] [--about <text>]
      [--public-out fixtures/demo-event.json]
      [--private-out <path outside the repo>]
      [--publish] [--relay <wss://…>]...

Private keys are written outside the repository and never included in the
public event. Use --publish to announce the identity to relays.`);
}

async function main() {
  const options = parseArgs(process.argv.slice(2));
  if (options.help) {
    usage();
    return 0;
  }
  const relays = options.relays.length ? options.relays : DEFAULT_RELAYS;
  const bch = generateBchKey('mainnet');
  const nostr = generateNostrKey();
  const identity = createIdentity({
    bchPrivateKey: bch.privateKey,
    nostrSecretKey: nostr.secretKey,
    network: 'mainnet',
    createdAt: options.createdAt ?? undefined,
    relays,
    displayName: options.name,
    about: options.about,
  });
  const verification = verifyIdentityEvent(identity.event);
  if (!verification.ok) throw new Error(`Generated identity failed self-verification: ${verification.errors.join('; ')}`);

  const publicPath = resolve(options.publicOut);
  await mkdir(dirname(publicPath), { recursive: true });
  await writeFile(publicPath, `${JSON.stringify(identity.event, null, 2)}\n`);

  const privatePath = ensureOutsideProject(options.privateOut);
  await mkdir(dirname(privatePath), { recursive: true });
  await writeFile(privatePath, `${JSON.stringify({
    warning: 'THROWAWAY DEMO KEYS. Never use for real funds. Keep out of the public repository.',
    network: 'mainnet',
    address: bch.address,
    npub: nostr.npub,
    eventId: identity.event.id,
    bch: {
      privateKeyHex: bch.privateKeyHex,
      wif: bch.wif,
      publicKeyHex: bch.publicKeyHex,
    },
    nostr: {
      secretKeyHex: nostr.secretKeyHex,
      nsec: nostr.nsec,
      publicKey: nostr.publicKey,
    },
  }, null, 2)}\n`, { mode: 0o600 });

  console.log('Demo identity created.');
  console.log(`  BCH address  ${bch.address}`);
  console.log(`  Nostr npub   ${nostr.npub}`);
  console.log(`  Event ID     ${identity.event.id}`);
  console.log(`  Public event ${publicPath}`);
  console.log(`  Private keys ${privatePath} (mode 0600, outside repo)`);
  console.log(`  Self-check   ${verification.checks.length} checks passed`);
  console.log('');
  console.log('Verify offline:');
  console.log(`  node src/cli/verify.mjs --event ${relative(PROJECT_ROOT, publicPath)}`);
  if (!options.publish) {
    console.log('');
    console.log('Publish when ready:');
    console.log(`  node src/cli/publish.mjs --event ${relative(PROJECT_ROOT, publicPath)}`);
    return 0;
  }

  console.log('');
  console.log(`Publishing to ${relays.length} relay(s)…`);
  const result = await publishEvent(identity.event, relays, { timeoutMs: 10000 });
  for (const relay of result.results) {
    console.log(`  ${relay.ok ? 'accepted' : 'failed  '} ${relay.relay}  ${relay.message}`);
  }
  console.log(`  ${result.accepted}/${result.total} relays accepted the event`);
  await mkdir('evidence', { recursive: true });
  await writeFile('evidence/public-relay-publish.json', `${JSON.stringify({
    generatedAt: new Date().toISOString(),
    eventId: identity.event.id,
    npub: nostr.npub,
    address: bch.address,
    relays,
    result,
  }, null, 2)}\n`);
  console.log('  Saved evidence/public-relay-publish.json');
  return result.accepted > 0 ? 0 : 1;
}

main()
  .then((code) => process.exit(code))
  .catch((error) => {
    console.error(`Error: ${error instanceof Error ? error.message : String(error)}`);
    process.exit(1);
  });
