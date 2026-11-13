/**
 * Nostr key handling, relay publishing/discovery and query helpers.
 * Uses nostr-tools for BIP-340 Schnorr signatures and NIP-01 relay access.
 */
import { finalizeEvent, generateSecretKey, getPublicKey, verifyEvent } from 'nostr-tools/pure';
import { decode as nip19Decode, npubEncode, nsecEncode } from 'nostr-tools/nip19';
import { SimplePool } from 'nostr-tools/pool';
import {
  ATTESTATION_TAG,
  IDENTITY_D_TAG,
  IDENTITY_EVENT_KIND,
  LIMITS,
} from './constants.js';
import { parseCashAddress } from './bch.js';
import {
  getTagValue,
  validateRelayUrl,
  verifyIdentityEvent,
} from './binding.js';
import {
  bytesToHex,
  hexToBytes,
  isHex,
  short,
  withTimeout,
} from './util.js';

export function generateNostrKey() {
  const secretKey = generateSecretKey();
  return nostrKeyFromSecret(secretKey);
}

export function nostrKeyFromSecret(secretKey) {
  if (!(secretKey instanceof Uint8Array) || secretKey.length !== 32) {
    throw new Error('Nostr secret key must be 32 bytes');
  }
  const publicKey = getPublicKey(secretKey);
  return {
    secretKey,
    secretKeyHex: bytesToHex(secretKey),
    nsec: nsecEncode(secretKey),
    publicKey,
    npub: npubEncode(publicKey),
  };
}

export function importNostrSecret(input) {
  const value = String(input || '').trim();
  if (!value) throw new Error('Enter an nsec or 32-byte hex secret key');
  if (value.startsWith('nsec1')) {
    const decoded = nip19Decode(value);
    if (decoded.type !== 'nsec' || !(decoded.data instanceof Uint8Array)) {
      throw new Error('Invalid nsec');
    }
    return nostrKeyFromSecret(decoded.data);
  }
  if (isHex(value, 32)) return nostrKeyFromSecret(hexToBytes(value));
  throw new Error('Expected an nsec1… or 64-character hex secret key');
}

/** Accept npub or 64-char hex; returns lowercase hex pubkey. */
export function parseNostrPublicKey(input) {
  const value = String(input || '').trim();
  if (!value) throw new Error('Enter an npub or hex public key');
  if (value.startsWith('npub1')) {
    const decoded = nip19Decode(value);
    if (decoded.type !== 'npub') throw new Error('Invalid npub');
    return decoded.data;
  }
  if (isHex(value, 32)) return value.toLowerCase();
  throw new Error('Expected an npub1… or 64-character hex public key');
}

export function normalizeRelays(relays) {
  const out = [];
  for (const relay of relays || []) {
    const valid = validateRelayUrl(relay);
    if (valid && !out.includes(valid)) out.push(valid);
    if (out.length >= LIMITS.relayCount) break;
  }
  return out;
}

/**
 * Publish an event to multiple relays. Per-relay acceptance is reported; a
 * single relay failure does not fail the whole operation. Returns after all
 * publish promises settle or time out.
 */
export async function publishEvent(event, relays, { timeoutMs = 8000 } = {}) {
  if (!event || typeof event !== 'object') throw new Error('No event to publish');
  if (!verifyEvent(event)) throw new Error('Refusing to publish an event with an invalid signature');
  const targets = normalizeRelays(relays);
  if (targets.length === 0) throw new Error('No valid relay URLs supplied');
  const pool = new SimplePool();
  let promises;
  try {
    promises = pool.publish(targets, event);
  } catch (error) {
    pool.destroy();
    throw error;
  }
  const results = await Promise.all(
    promises.map((promise, index) => withTimeout(promise, timeoutMs, 'Relay publish timed out')
      .then((message) => ({ relay: targets[index], ok: true, message: String(message || 'accepted') }))
      .catch((error) => ({
        relay: targets[index],
        ok: false,
        message: error instanceof Error ? error.message : String(error),
      }))),
  );
  pool.destroy();
  return {
    eventId: event.id,
    accepted: results.filter((result) => result.ok).length,
    total: results.length,
    results,
  };
}

/** Query relays for events matching one NIP-01 filter. */
export async function fetchEvents(relays, filter, { maxWaitMs = 6500 } = {}) {
  const targets = normalizeRelays(relays);
  if (targets.length === 0) return { events: [], relays: [], errors: ['No valid relays'] };
  const pool = new SimplePool();
  let raw = [];
  try {
    raw = await pool.querySync(targets, filter, { maxWait: maxWaitMs });
  } catch (error) {
    pool.destroy();
    return {
      events: [],
      relays: targets,
      errors: [error instanceof Error ? error.message : String(error)],
    };
  }
  const connection = pool.listConnectionStatus();
  pool.destroy();
  const seen = new Set();
  const events = [];
  for (const event of raw) {
    if (!event || typeof event.id !== 'string' || seen.has(event.id)) continue;
    seen.add(event.id);
    if (!verifyEvent(event)) continue;
    events.push(event);
  }
  events.sort((a, b) => b.created_at - a.created_at);
  return {
    events,
    relays: targets.map((relay) => ({ relay, connected: Boolean(connection.get(relay)) })),
    errors: [],
  };
}

export function identifyQuery(raw) {
  let value = String(raw || '').trim();
  if (value.startsWith('nostr:')) value = value.slice('nostr:'.length);
  if (!value) return { type: 'empty', error: 'Enter an npub, CashAddr, event ID or identity ID' };
  if (value.startsWith('npub1')) {
    try {
      return { type: 'npub', nostrPublicKey: parseNostrPublicKey(value), input: value };
    } catch (error) {
      return { type: 'invalid', error: error.message };
    }
  }
  if (value.startsWith('nsec1')) return { type: 'invalid', error: 'Never paste a secret key into a lookup field' };
  if (value.startsWith('note1') || value.startsWith('nevent1')) {
    try {
      const decoded = nip19Decode(value);
      const id = decoded.type === 'note' ? decoded.data : decoded.data?.id;
      if (isHex(id, 32)) return { type: 'event', eventId: id, input: value };
    } catch {
      return { type: 'invalid', error: 'Invalid note/nevent' };
    }
  }
  if (value.startsWith('bchnostr:v1:')) {
    const id = value.slice('bchnostr:v1:'.length);
    if (isHex(id, 32)) return { type: 'event', eventId: id, input: value };
  }
  if (isHex(value, 32)) {
    return { type: 'hex-or-event', value: value.toLowerCase(), input: value };
  }
  const address = parseCashAddress(value);
  if (!address.error) {
    return { type: 'address', address: address.address, network: address.network, input: value };
  }
  return { type: 'invalid', error: address.error };
}

/** Discover identity events by npub, BCH address or event id. */
export async function discoverIdentity(relays, rawQuery, { maxWaitMs = 6500 } = {}) {
  const query = identifyQuery(rawQuery);
  if (query.type === 'invalid' || query.type === 'empty') {
    return { query, events: [], candidates: [], relays: [], errors: [query.error] };
  }
  const filters = [];
  if (query.type === 'npub') {
    filters.push({
      kinds: [IDENTITY_EVENT_KIND],
      authors: [query.nostrPublicKey],
      '#d': [IDENTITY_D_TAG],
      limit: 10,
    });
  } else if (query.type === 'address') {
    filters.push({
      kinds: [IDENTITY_EVENT_KIND],
      '#b': [query.address],
      '#d': [IDENTITY_D_TAG],
      limit: 20,
    });
  } else if (query.type === 'event') {
    filters.push({ ids: [query.eventId], limit: 5 });
  } else if (query.type === 'hex-or-event') {
    filters.push({
      kinds: [IDENTITY_EVENT_KIND],
      authors: [query.value],
      '#d': [IDENTITY_D_TAG],
      limit: 10,
    });
    filters.push({ ids: [query.value], limit: 5 });
  }
  const responses = await Promise.all(
    filters.map((filter) => fetchEvents(relays, filter, { maxWaitMs })),
  );
  const seen = new Set();
  const events = [];
  for (const response of responses) {
    for (const event of response.events) {
      if (seen.has(event.id)) continue;
      seen.add(event.id);
      events.push(event);
    }
  }
  const candidates = events
    .filter((event) => event.kind === IDENTITY_EVENT_KIND
      && getTagValue(event, 'd') === IDENTITY_D_TAG)
    .map((event) => ({ event, result: verifyIdentityEvent(event) }))
    .sort((a, b) => Number(b.result.ok) - Number(a.result.ok) || b.event.created_at - a.event.created_at);
  return {
    query,
    events,
    candidates,
    relays: responses[0]?.relays || [],
    errors: responses.flatMap((response) => response.errors),
  };
}

export async function fetchIdentityByNpub(relays, npub) {
  return discoverIdentity(relays, npub);
}

export async function fetchIdentityByAddress(relays, address) {
  return discoverIdentity(relays, address);
}

export async function fetchAttestations(relays, subjectPublicKey, { maxWaitMs = 6500 } = {}) {
  const filter = {
    kinds: [IDENTITY_EVENT_KIND],
    '#p': [subjectPublicKey],
    '#t': [ATTESTATION_TAG],
    limit: 100,
  };
  const response = await fetchEvents(relays, filter, { maxWaitMs });
  return {
    ...response,
    events: response.events.filter((event) => getTagValue(event, 't') === ATTESTATION_TAG),
  };
}

/** Create and sign an arbitrary Nostr event template. */
export function signNostrEvent(template, secretKey) {
  return finalizeEvent(template, secretKey);
}

export function describeEvent(event) {
  return `${event.kind}:${short(event.id, 8, 6)} by ${short(event.pubkey, 8, 6)}`;
}
