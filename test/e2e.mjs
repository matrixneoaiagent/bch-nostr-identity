#!/usr/bin/env node
/**
 * Deterministic end-to-end tests for the BCH x Nostr identity library.
 * Runs against an in-process NIP-01 relay; no public network required.
 *
 *   node test/e2e.mjs
 */
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import process from 'node:process';
import { finalizeEvent } from 'nostr-tools/pure';
import {
  buildPaymentUri,
  buildBindingMessage,
  createAttestation,
  createAuthChallenge,
  createAuthResponse,
  createIdentity,
  discoverIdentity,
  fetchAttestations,
  generateBchKey,
  generateNostrKey,
  importBchWif,
  importNostrSecret,
  nowSeconds,
  parsePaymentUri,
  publishEvent,
  satsToBch,
  verifyAttestation,
  verifyAuthResponse,
  verifyBchMessage,
  verifyIdentityEvent,
  verifyIdentityJson,
} from '../src/core/index.js';
import { startRelay } from './local-relay.mjs';

const execFileAsync = promisify(execFile);
const results = [];
const context = { relay: null };

function record(name, ok, detail = '') {
  results.push({ name, ok, detail, at: new Date().toISOString() });
  console.log(`${ok ? '✓' : '✗'} ${name}${detail ? ` — ${detail}` : ''}`);
}

async function test(name, fn) {
  const started = Date.now();
  try {
    const detail = await fn();
    record(name, true, typeof detail === 'string' ? detail : `${Date.now() - started}ms`);
  } catch (error) {
    record(name, false, error instanceof Error ? error.message : String(error));
    console.error(`  ${error instanceof Error ? error.stack : error}`);
  }
}

function reSign(event, secretKey, mutate) {
  const content = JSON.parse(event.content);
  mutate(content, event);
  return finalizeEvent({
    kind: event.kind,
    created_at: event.created_at,
    tags: event.tags,
    content: JSON.stringify(content),
  }, secretKey);
}

function keyset() {
  const bch = generateBchKey('mainnet');
  const nostr = generateNostrKey();
  return { bch, nostr };
}

async function main() {
  const relay = await startRelay({ port: 0, quiet: true });
  context.relay = relay;
  console.log(`Local relay: ${relay.url}\n`);

  const aliceKeys = keyset();
  const bobKeys = keyset();
  let alice;
  let aliceResult;
  let bob;
  let bobResult;

  await test('generates distinct BCH and Nostr keys; WIF/nsec round-trip', async () => {
    assert.notEqual(aliceKeys.bch.address, bobKeys.bch.address);
    assert.notEqual(aliceKeys.nostr.npub, bobKeys.nostr.npub);
    assert.match(aliceKeys.bch.address, /^bitcoincash:q/);
    assert.match(aliceKeys.nostr.npub, /^npub1/);
    assert.equal(importBchWif(aliceKeys.bch.wif, 'mainnet').address, aliceKeys.bch.address);
    assert.equal(importNostrSecret(aliceKeys.nostr.nsec).publicKey, aliceKeys.nostr.publicKey);
    const wallet = verifyBchMessage({
      message: 'round-trip',
      signatureBase64: (await import('../src/core/bch.js')).signBchMessage('round-trip', aliceKeys.bch.privateKey).signature,
      publicKey: aliceKeys.bch.publicKeyHex,
      address: aliceKeys.bch.address,
    });
    assert.equal(wallet.ok, true, wallet.error);
    return aliceKeys.bch.address;
  });

  await test('creates and fully verifies Alice identity (20 checks)', async () => {
    alice = createIdentity({
      bchPrivateKey: aliceKeys.bch.privateKey,
      nostrSecretKey: aliceKeys.nostr.secretKey,
      relays: [context.relay.url],
      displayName: 'Alice',
      about: 'Test issuer',
      createdAt: nowSeconds(),
    });
    aliceResult = verifyIdentityEvent(alice.event);
    assert.equal(aliceResult.ok, true, aliceResult.errors.join('; '));
    assert.ok(aliceResult.checks.length >= 20);
    assert.equal(aliceResult.identity.npub, aliceKeys.nostr.npub);
    assert.equal(aliceResult.identity.bchAddress, aliceKeys.bch.address);
    return aliceResult.identity.identityId;
  });

  await test('creates and verifies Bob identity', async () => {
    bob = createIdentity({
      bchPrivateKey: bobKeys.bch.privateKey,
      nostrSecretKey: bobKeys.nostr.secretKey,
      relays: [context.relay.url],
      displayName: 'Bob',
    });
    bobResult = verifyIdentityEvent(bob.event);
    assert.equal(bobResult.ok, true, bobResult.errors.join('; '));
    return bobResult.identity.npub;
  });

  await test('verifies event JSON offline and via wrapper object', async () => {
    const offline = verifyIdentityJson(JSON.stringify(alice.event));
    assert.equal(offline.ok, true, offline.errors.join('; '));
    const wrapped = verifyIdentityJson({ event: alice.event });
    assert.equal(wrapped.ok, true, wrapped.errors.join('; '));
    return 'no network used';
  });

  await test('rejects a BCH signature tampered after re-signing the Nostr event', async () => {
    const tampered = reSign(alice.event, aliceKeys.nostr.secretKey, (doc) => {
      const bytes = Buffer.from(doc.bchSignature, 'base64');
      bytes[10] ^= 0x01;
      doc.bchSignature = bytes.toString('base64');
    });
    const result = verifyIdentityEvent(tampered);
    assert.equal(result.ok, false);
    assert.ok(result.checks.some((check) => check.id === 'bch_signature' && !check.ok));
    return 'event valid, wallet proof invalid';
  });

  await test('rejects a binding message that no longer round-trips', async () => {
    const tampered = reSign(alice.event, aliceKeys.nostr.secretKey, (doc) => {
      doc.bindingMessage = doc.bindingMessage.replace('network: mainnet', 'network: testnet');
    });
    const result = verifyIdentityEvent(tampered);
    assert.equal(result.ok, false);
    assert.ok(result.checks.some((check) => !check.ok));
    return 'canonical binding check failed';
  });

  await test('rejects an address swapped into the document', async () => {
    const tampered = reSign(alice.event, aliceKeys.nostr.secretKey, (doc) => {
      doc.bchAddress = bobKeys.bch.address;
      doc.bchPublicKey = bobKeys.bch.publicKeyHex;
    });
    const result = verifyIdentityEvent(tampered);
    assert.equal(result.ok, false);
    assert.ok(result.checks.some((check) => check.id === 'binding_fields' && !check.ok));
    assert.ok(result.checks.some((check) => check.id === 'bch_signature' && !check.ok));
    return 'signature commits to original address';
  });

  await test('rejects a document copied under a different Nostr key', async () => {
    const stolen = JSON.parse(alice.event.content);
    const replay = finalizeEvent({
      kind: 30078,
      created_at: alice.event.created_at,
      tags: alice.event.tags,
      content: JSON.stringify(stolen),
    }, bobKeys.nostr.secretKey);
    const result = verifyIdentityEvent(replay);
    assert.equal(result.ok, false);
    assert.ok(result.checks.some((check) => check.id === 'document_nostr_pubkey' && !check.ok));
    return 'binding commits to Alice npub';
  });

  await test('rejects the same private key used for BCH and Nostr', async () => {
    const attack = createIdentity({
      bchPrivateKey: aliceKeys.bch.privateKey,
      nostrSecretKey: aliceKeys.bch.privateKey,
      allowInsecureKeyReuse: true,
    });
    const result = verifyIdentityEvent(attack.event);
    assert.equal(result.ok, false);
    assert.ok(result.checks.some((check) => check.id === 'key_separation' && !check.ok));
    return 'key separation check failed as intended';
  });

  await test('rejects an expired NIP-40 identity event', async () => {
    const expired = finalizeEvent({
      kind: alice.event.kind,
      created_at: alice.event.created_at,
      tags: [...alice.event.tags, ['expiration', String(nowSeconds() - 10)]],
      content: alice.event.content,
    }, aliceKeys.nostr.secretKey);
    const result = verifyIdentityEvent(expired);
    assert.equal(result.ok, false);
    assert.ok(result.checks.some((check) => check.id === 'expiration' && !check.ok));
    return 'expiration tag enforced';
  });

  await test('publishes Alice and Bob to the local relay', async () => {
    const a = await publishEvent(alice.event, [context.relay.url]);
    const b = await publishEvent(bob.event, [context.relay.url]);
    assert.equal(a.accepted, 1, a.results[0].message);
    assert.equal(b.accepted, 1, b.results[0].message);
    return `${context.relay.events.length} events stored`;
  });

  await test('discovers Alice by npub', async () => {
    const discovery = await discoverIdentity([context.relay.url], aliceKeys.nostr.npub);
    assert.equal(discovery.candidates.length, 1);
    assert.equal(discovery.candidates[0].result.ok, true);
    assert.equal(discovery.candidates[0].event.id, alice.event.id);
    return discovery.candidates[0].result.identity.identityId;
  });

  await test('discovers Alice by BCH address using the NIP-01 #b tag', async () => {
    const discovery = await discoverIdentity([context.relay.url], aliceKeys.bch.address);
    assert.equal(discovery.candidates.length, 1);
    assert.equal(discovery.candidates[0].result.ok, true);
    assert.equal(discovery.query.type, 'address');
    return `filter #b=${aliceKeys.bch.address}`;
  });

  await test('discovers Alice by event ID and bchnostr identity ID', async () => {
    const byId = await discoverIdentity([context.relay.url], alice.event.id);
    assert.equal(byId.candidates.length, 1);
    assert.equal(byId.candidates[0].event.id, alice.event.id);
    const byIdentity = await discoverIdentity([context.relay.url], `bchnostr:v1:${alice.event.id}`);
    assert.equal(byIdentity.candidates.length, 1);
    return 'both lookup forms work';
  });

  await test('replacement: newer identity event supersedes the old one on the relay', async () => {
    const replacementBch = generateBchKey('mainnet');
    const replacement = createIdentity({
      bchPrivateKey: replacementBch.privateKey,
      nostrSecretKey: aliceKeys.nostr.secretKey,
      relays: [context.relay.url],
      displayName: 'Alice (new wallet)',
    });
    const published = await publishEvent(replacement.event, [context.relay.url]);
    assert.equal(published.accepted, 1);
    const discovery = await discoverIdentity([context.relay.url], aliceKeys.nostr.npub);
    assert.equal(discovery.candidates.length, 1);
    assert.equal(discovery.candidates[0].event.id, replacement.event.id);
    assert.equal(discovery.candidates[0].result.ok, true);
    return `replaced by ${replacement.event.id.slice(0, 12)}…`;
  });

  await test('challenge-response authentication succeeds', async () => {
    const challenge = createAuthChallenge({ domain: 'demo.bch-identity.local' });
    const response = createAuthResponse({
      identityEvent: alice.event,
      bchKey: aliceKeys.bch,
      nostrKey: aliceKeys.nostr,
      challenge,
    });
    const result = verifyAuthResponse({
      response: response.event,
      identityResult: aliceResult,
      challenge,
      usedChallenges: [],
    });
    assert.equal(result.ok, true, result.errors.join('; '));
    assert.equal(result.session.npub, aliceKeys.nostr.npub);
    context.auth = { challenge, response, result };
    return `session ${result.session.authEventId.slice(0, 12)}…`;
  });

  await test('authentication challenge replay is rejected', async () => {
    const { challenge, response } = context.auth;
    const replay = verifyAuthResponse({
      response: response.event,
      identityResult: aliceResult,
      challenge,
      usedChallenges: new Set([challenge.challenge]),
    });
    assert.equal(replay.ok, false);
    assert.ok(replay.checks.some((check) => check.id === 'challenge_reuse' && !check.ok));
    return 'single-use nonce enforced';
  });

  await test('authentication fails with a mismatched identity', async () => {
    const { challenge, response } = context.auth;
    const result = verifyAuthResponse({
      response: response.event,
      identityResult: bobResult,
      challenge,
      usedChallenges: [],
    });
    assert.equal(result.ok, false);
    return 'signer/identity mismatch rejected';
  });

  await test('authentication fails with an expired challenge', async () => {
    const challenge = createAuthChallenge({ domain: 'demo.local', now: nowSeconds() - 1000, ttlSeconds: 300 });
    const response = createAuthResponse({
      identityEvent: alice.event,
      bchKey: aliceKeys.bch,
      nostrKey: aliceKeys.nostr,
      challenge,
    });
    const result = verifyAuthResponse({
      response: response.event,
      identityResult: aliceResult,
      challenge,
      usedChallenges: [],
    });
    assert.equal(result.ok, false);
    assert.ok(result.checks.some((check) => check.id === 'challenge_expiry' && !check.ok));
    return '5-minute window enforced';
  });

  await test('authentication fails when the live BCH proof is tampered', async () => {
    const { challenge, response } = context.auth;
    const tampered = finalizeEvent({
      kind: response.event.kind,
      created_at: response.event.created_at,
      tags: response.event.tags,
      content: (() => {
        const content = JSON.parse(response.event.content);
        content.bchSignature = Buffer.from('bad signature').toString('base64');
        return JSON.stringify(content);
      })(),
    }, aliceKeys.nostr.secretKey);
    const result = verifyAuthResponse({
      response: tampered,
      identityResult: aliceResult,
      challenge,
      usedChallenges: [],
    });
    assert.equal(result.ok, false);
    assert.ok(result.checks.some((check) => check.id === 'auth_bch_signature' && !check.ok));
    return 'Nostr signature valid, BCH signature rejected';
  });

  await test('creates, verifies, publishes and discovers an attestation', async () => {
    const attestation = createAttestation({
      issuerIdentityEvent: alice.event,
      issuerBchKey: aliceKeys.bch,
      issuerNostrKey: aliceKeys.nostr,
      subjectNostrPublicKey: bobKeys.nostr.publicKey,
      subjectBchAddress: bobKeys.bch.address,
      schema: 'membership',
      claim: 'Core contributor since 2026',
    });
    const verified = verifyAttestation({
      event: attestation.event,
      issuerIdentityResult: aliceResult,
      expectedSubject: { nostrPublicKey: bobKeys.nostr.publicKey, bchAddress: bobKeys.bch.address },
    });
    assert.equal(verified.ok, true, verified.errors.join('; '));
    const published = await publishEvent(attestation.event, [context.relay.url]);
    assert.equal(published.accepted, 1);
    const fetched = await fetchAttestations([context.relay.url], bobKeys.nostr.publicKey);
    assert.ok(fetched.events.some((event) => event.id === attestation.event.id));
    context.attestation = attestation.event;
    return `${verified.attestation.schema}: ${verified.attestation.claim}`;
  });

  await test('rejects an attestation whose claim was changed and re-signed', async () => {
    const tampered = reSign(context.attestation, aliceKeys.nostr.secretKey, (attestation) => {
      attestation.claim = 'Core contributor since 1999';
    });
    const result = verifyAttestation({
      event: tampered,
      issuerIdentityResult: aliceResult,
    });
    assert.equal(result.ok, false);
    assert.ok(result.checks.some((check) => check.id === 'attestation_message' && !check.ok));
    assert.ok(result.checks.some((check) => check.id === 'issuer_bch_signature' && !check.ok));
    return 'issuer wallet proof covers the claim';
  });

  await test('rejects an attestation for the wrong expected subject', async () => {
    const result = verifyAttestation({
      event: context.attestation,
      issuerIdentityResult: aliceResult,
      expectedSubject: { nostrPublicKey: aliceKeys.nostr.publicKey, bchAddress: aliceKeys.bch.address },
    });
    assert.equal(result.ok, false);
    assert.ok(result.checks.some((check) => check.id === 'expected_subject' && !check.ok));
    return 'subject mismatch detected';
  });

  await test('builds and parses BIP21 payment links with exact sats', async () => {
    const payment = buildPaymentUri({
      address: bobKeys.bch.address,
      amountBch: '0.00123456',
      label: 'Coffee & cake',
      message: 'Thanks',
    });
    assert.equal(payment.amountSats, 123456);
    assert.equal(satsToBch(payment.amountSats), '0.00123456');
    assert.match(payment.uri, /^bitcoincash:q/);
    const parsed = parsePaymentUri(payment.uri);
    assert.equal(parsed.address, bobKeys.bch.address);
    assert.equal(parsed.amountBch, '0.00123456');
    assert.equal(parsed.label, 'Coffee & cake');
    assert.throws(() => buildPaymentUri({ address: bobKeys.bch.address, amountBch: '0.000000001' }));
    return payment.uri;
  });

  await test('CLI verifier accepts the demo event and exits 0', async () => {
    const { stdout } = await execFileAsync(process.execPath, [
      'src/cli/verify.mjs', '--event', 'fixtures/demo-event.json', '--json', '--no-color',
    ], { cwd: new URL('..', import.meta.url).pathname, timeout: 30000 });
    const parsed = JSON.parse(stdout);
    assert.equal(parsed.ok, true, (parsed.errors || []).join('; '));
    return parsed.identity.identityId;
  });

  await test('CLI verifier rejects a tampered event and exits 1', async () => {
    const tampered = reSign(alice.event, aliceKeys.nostr.secretKey, (doc) => {
      doc.bchAddress = bobKeys.bch.address;
    });
    const tamperDir = await mkdtemp(join(tmpdir(), 'bchnostr-tamper-'));
    const tamperPath = join(tamperDir, 'tampered-event.json');
    await writeFile(tamperPath, JSON.stringify(tampered, null, 2));
    let exitCode = 0;
    try {
      await execFileAsync(process.execPath, [
        'src/cli/verify.mjs', '--event', tamperPath, '--no-color',
      ], { cwd: new URL('..', import.meta.url).pathname, timeout: 30000 });
    } catch (error) {
      exitCode = error.code;
    }
    assert.equal(exitCode, 1);
    return 'exit status 1';
  });

  const passed = results.filter((result) => result.ok).length;
  const failed = results.length - passed;
  await mkdir('evidence', { recursive: true });
  await writeFile('evidence/e2e-report.json', `${JSON.stringify({
    generatedAt: new Date().toISOString(),
    node: process.version,
    relay: context.relay.url,
    passed,
    failed,
    results,
  }, null, 2)}\n`);

  console.log(`\n${passed} passed, ${failed} failed`);
  console.log('Report: evidence/e2e-report.json');
  await context.relay.close();
  process.exitCode = failed === 0 ? 0 : 1;
}

main().catch(async (error) => {
  console.error(error);
  if (context.relay) await context.relay.close();
  process.exitCode = 1;
});
