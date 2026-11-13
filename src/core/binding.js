/**
 * Identity document construction and full verification.
 *
 * Trust model in one paragraph: a Nostr key signs an addressable event whose
 * content includes a BCH signed message. The BCH message commits to the BCH
 * address, BCH public key, Nostr public key and creation time. Therefore a
 * valid event proves that the holder of the BCH key consented to link that
 * exact wallet to that exact Nostr key, and the Nostr signature proves the
 * event was published by that Nostr key. No server, registrar or custodian is
 * involved.
 */
import {
  getEventHash,
  getPublicKey,
  finalizeEvent,
  verifyEvent,
} from 'nostr-tools/pure';
import { npubEncode } from 'nostr-tools/nip19';
import {
  BCH_MESSAGE_PREFIX_ID,
  BCH_SIGNATURE_ALGORITHM,
  IDENTITY_D_TAG,
  IDENTITY_EVENT_KIND,
  IDENTITY_TAG,
  IDENTITY_TYPE,
  LIMITS,
  NETWORKS,
  PROTOCOL_VERSION,
} from './constants.js';
import {
  addressFromPublicKey,
  bchKeyFromPrivate,
  parseCashAddress,
  sameUnderlyingKey,
  signBchMessage,
  verifyBchMessage,
} from './bch.js';
import {
  bytesToBase64,
  cleanText,
  hexToBytes,
  isHex,
  isoFromSeconds,
  nowSeconds,
  safeJsonParse,
  secondsFromIso,
  short,
  utf8,
} from './util.js';

export const BINDING_TITLE = 'BCH-Nostr Identity Binding';

export function validateNostrSecretKey(secretKey) {
  if (!(secretKey instanceof Uint8Array) || secretKey.length !== 32) return false;
  try {
    getPublicKey(secretKey);
    return true;
  } catch {
    return false;
  }
}

export function nostrPublicKeyFromSecret(secretKey) {
  if (!validateNostrSecretKey(secretKey)) throw new Error('Invalid Nostr secret key');
  return getPublicKey(secretKey);
}

/**
 * Canonical binding text. Keep this function and parseBindingMessage in sync.
 * Newlines are not allowed inside values, so the format is unambiguous.
 */
export function buildBindingMessage({
  network,
  bchAddress,
  bchPublicKey,
  nostrPublicKey,
  createdAt,
}) {
  const createdAtIso = typeof createdAt === 'number'
    ? isoFromSeconds(createdAt)
    : createdAt;
  return [
    BINDING_TITLE,
    `version: ${PROTOCOL_VERSION}`,
    `network: ${network}`,
    `bch_address: ${bchAddress}`,
    `bch_public_key: ${bchPublicKey.toLowerCase()}`,
    `nostr_public_key: ${nostrPublicKey.toLowerCase()}`,
    `created_at: ${createdAtIso}`,
  ].join('\n');
}

export function parseBindingMessage(message) {
  if (typeof message !== 'string') return { ok: false, error: 'Binding message must be text' };
  if (utf8(message).length > LIMITS.bindingMessageBytes) {
    return { ok: false, error: 'Binding message is too large' };
  }
  if (message.includes('\r')) return { ok: false, error: 'Binding message must use LF newlines' };
  const lines = message.split('\n');
  if (lines.length !== 7 || lines[0] !== BINDING_TITLE) {
    return { ok: false, error: 'Unexpected binding message structure' };
  }
  const expected = [
    'version',
    'network',
    'bch_address',
    'bch_public_key',
    'nostr_public_key',
    'created_at',
  ];
  const fields = {};
  for (let i = 0; i < expected.length; i += 1) {
    const line = lines[i + 1];
    const prefix = `${expected[i]}: `;
    if (!line.startsWith(prefix)) {
      return { ok: false, error: `Expected "${expected[i]}" on line ${i + 2}` };
    }
    const value = line.slice(prefix.length);
    if (!value || /[\u0000-\u001f]/.test(value)) {
      return { ok: false, error: `Invalid value for ${expected[i]}` };
    }
    fields[expected[i]] = value;
  }
  const version = Number(fields.version);
  if (version !== PROTOCOL_VERSION) {
    return { ok: false, error: `Unsupported binding version: ${fields.version}` };
  }
  if (!NETWORKS[fields.network]) {
    return { ok: false, error: `Unsupported network: ${fields.network}` };
  }
  if (!isHex(fields.bch_public_key, 33)) {
    return { ok: false, error: 'BCH public key must be 33-byte hex' };
  }
  if (!isHex(fields.nostr_public_key, 32)) {
    return { ok: false, error: 'Nostr public key must be 32-byte hex' };
  }
  const createdAt = secondsFromIso(fields.created_at);
  if (createdAt === null) {
    return { ok: false, error: 'created_at must be a second-aligned ISO timestamp' };
  }
  const address = parseCashAddress(fields.bch_address, fields.network);
  if (address.error) return { ok: false, error: address.error };
  if (address.address !== fields.bch_address) {
    return { ok: false, error: 'BCH address is not in canonical CashAddr form' };
  }
  return {
    ok: true,
    fields: {
      version,
      network: fields.network,
      bchAddress: fields.bch_address,
      bchPublicKey: fields.bch_public_key.toLowerCase(),
      nostrPublicKey: fields.nostr_public_key.toLowerCase(),
      createdAt,
      createdAtIso: fields.created_at,
    },
  };
}

function buildIdentityTags(doc) {
  return [
    ['d', IDENTITY_D_TAG],
    // NIP-01 only requires relays to index single-letter tags, so `b` is the
    // address lookup key. `bch` is kept as a human-readable mirror but is not
    // used for discovery filters.
    ['b', doc.bchAddress],
    ['bch', doc.bchAddress],
    ['bch-pubkey', doc.bchPublicKey],
    ['t', IDENTITY_TAG],
    ['client', 'bch-nostr-identity-poc'],
  ];
}

/**
 * Create identity material. Private keys are returned to the caller and must
 * never be published. `allowInsecureKeyReuse` exists only so tests can build
 * an attack fixture that verification must reject.
 */
export function createIdentity({
  bchPrivateKey,
  nostrSecretKey,
  network = 'mainnet',
  createdAt = nowSeconds(),
  relays = [],
  displayName,
  about,
  allowInsecureKeyReuse = false,
}) {
  if (!NETWORKS[network]) throw new Error(`Unsupported network: ${network}`);
  const bch = bchKeyFromPrivate(bchPrivateKey, network);
  if (!validateNostrSecretKey(nostrSecretKey)) throw new Error('Invalid Nostr secret key');
  const nostrPublicKey = nostrPublicKeyFromSecret(nostrSecretKey);
  if (!allowInsecureKeyReuse && sameUnderlyingKey(bch.publicKeyHex, nostrPublicKey)) {
    throw new Error('Refusing to use the same key material for BCH and Nostr');
  }
  const createdAtIso = isoFromSeconds(createdAt);
  const bindingMessage = buildBindingMessage({
    network,
    bchAddress: bch.address,
    bchPublicKey: bch.publicKeyHex,
    nostrPublicKey,
    createdAt: createdAtIso,
  });
  const signed = signBchMessage(bindingMessage, bchPrivateKey);
  const doc = {
    type: IDENTITY_TYPE,
    version: PROTOCOL_VERSION,
    network,
    bchAddress: bch.address,
    bchPublicKey: bch.publicKeyHex,
    nostrPublicKey,
    bindingMessage,
    bchSignature: signed.signature,
    bchSignatureAlgorithm: BCH_SIGNATURE_ALGORITHM,
    bchMessagePrefix: BCH_MESSAGE_PREFIX_ID,
    createdAt,
    relays: normalizeRelayList(relays),
  };
  const cleanDisplayName = cleanText(displayName, LIMITS.displayName);
  const cleanAbout = cleanText(about, LIMITS.about);
  if (cleanDisplayName) doc.displayName = cleanDisplayName;
  if (cleanAbout) doc.about = cleanAbout;
  const event = finalizeEvent(
    {
      kind: IDENTITY_EVENT_KIND,
      created_at: createdAt,
      tags: buildIdentityTags(doc),
      content: JSON.stringify(doc),
    },
    nostrSecretKey,
  );
  return { bch, nostr: { secretKey: nostrSecretKey, publicKey: nostrPublicKey }, doc, event };
}

export function normalizeRelayList(relays) {
  if (!Array.isArray(relays)) return [];
  const out = [];
  for (const raw of relays) {
    const url = validateRelayUrl(raw);
    if (url && !out.includes(url)) out.push(url);
    if (out.length >= LIMITS.relayCount) break;
  }
  return out;
}

/** Only ws:// and wss:// relay URLs are accepted; no credentials or fragments. */
export function validateRelayUrl(raw) {
  if (typeof raw !== 'string') return null;
  const value = raw.trim();
  if (!value || value.length > LIMITS.relayUrlLength) return null;
  try {
    const url = new URL(value);
    if (!['ws:', 'wss:'].includes(url.protocol)) return null;
    if (url.username || url.password || url.search || url.hash) return null;
    if (!url.hostname) return null;
    return url.href.replace(/\/$/, '');
  } catch {
    return null;
  }
}

export function getTagValues(event, name) {
  if (!event || !Array.isArray(event.tags)) return [];
  return event.tags
    .filter((tag) => Array.isArray(tag) && tag[0] === name && typeof tag[1] === 'string')
    .map((tag) => tag[1]);
}

export function getTagValue(event, name) {
  return getTagValues(event, name)[0];
}

/** Extract and parse the document from an event without trusting it. */
export function parseIdentityDocument(event) {
  if (!event || typeof event.content !== 'string') {
    return { ok: false, error: 'Event has no content' };
  }
  if (utf8(event.content).length > LIMITS.contentBytes) {
    return { ok: false, error: 'Event content is too large' };
  }
  const parsed = safeJsonParse(event.content);
  if (parsed.error) return { ok: false, error: `Content is not JSON: ${parsed.error}` };
  const doc = parsed.value;
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    return { ok: false, error: 'Identity document must be a JSON object' };
  }
  return { ok: true, doc };
}

const REQUIRED_STRING_FIELDS = [
  'type',
  'network',
  'bchAddress',
  'bchPublicKey',
  'nostrPublicKey',
  'bindingMessage',
  'bchSignature',
  'bchSignatureAlgorithm',
  'bchMessagePrefix',
];

function pushCheck(checks, id, label, ok, detail) {
  checks.push({ id, label, ok: Boolean(ok), detail: detail ? String(detail) : '' });
  return Boolean(ok);
}

/**
 * Verify a kind-30078 identity event. Returns a structured checklist suitable
 * for a UI as well as a normalized identity summary.
 */
export function verifyIdentityEvent(event, options = {}) {
  const now = options.now ?? nowSeconds();
  const checks = [];
  const errors = [];
  const warnings = [];
  const fail = (id, label, detail) => {
    pushCheck(checks, id, label, false, detail);
    errors.push(`${label}: ${detail}`);
    return false;
  };

  if (!event || typeof event !== 'object') {
    fail('event_json', 'Event is a JSON object', 'No event supplied');
    return { ok: false, checks, errors, warnings, identity: null, event: null };
  }
  if (event.kind !== IDENTITY_EVENT_KIND) {
    fail('event_kind', 'NIP-78 identity event (kind 30078)', `Got kind ${event.kind}`);
  } else {
    pushCheck(checks, 'event_kind', 'NIP-78 identity event (kind 30078)', true, 'kind 30078');
  }
  if (typeof event.content !== 'string' || utf8(event.content).length > LIMITS.contentBytes) {
    fail('content_size', 'Content is bounded JSON text', 'Missing or oversized content');
  } else {
    pushCheck(checks, 'content_size', 'Content is bounded JSON text', true, `${utf8(event.content).length} bytes`);
  }
  const dTags = getTagValues(event, 'd');
  if (dTags.length !== 1 || dTags[0] !== IDENTITY_D_TAG) {
    fail('d_tag', 'Addressable event uses d=bch-identity', `d tags: ${JSON.stringify(dTags)}`);
  } else {
    pushCheck(checks, 'd_tag', 'Addressable event uses d=bch-identity', true, IDENTITY_D_TAG);
  }

  let eventIdOk = false;
  try {
    eventIdOk = typeof event.id === 'string'
      && getEventHash({
        kind: event.kind,
        pubkey: event.pubkey,
        created_at: event.created_at,
        tags: event.tags,
        content: event.content,
      }) === event.id;
  } catch (error) {
    eventIdOk = false;
  }
  pushCheck(checks, 'event_id', 'Nostr event ID matches SHA-256 commitment', eventIdOk,
    eventIdOk ? short(event.id) : 'Event ID does not match content');
  if (!eventIdOk) errors.push('Nostr event ID does not match the signed content.');

  let nostrSignatureOk = false;
  if (eventIdOk) {
    try {
      nostrSignatureOk = verifyEvent(event);
    } catch {
      nostrSignatureOk = false;
    }
  }
  pushCheck(checks, 'nostr_signature', 'Nostr Schnorr signature verifies', nostrSignatureOk,
    nostrSignatureOk ? 'BIP-340 signature valid' : 'Bad or missing event signature');
  if (!nostrSignatureOk) {
    errors.push('Nostr event signature is invalid.');
    return { ok: false, checks, errors, warnings, identity: null, event };
  }

  if (!isHex(event.pubkey, 32)) {
    fail('nostr_pubkey', 'Nostr public key is 32-byte hex', String(event.pubkey));
  } else {
    pushCheck(checks, 'nostr_pubkey', 'Nostr public key is 32-byte hex', true, short(event.pubkey));
  }

  const parsedDoc = parseIdentityDocument(event);
  if (!parsedDoc.ok) {
    fail('document_json', 'Identity document parses as JSON', parsedDoc.error);
    return { ok: false, checks, errors, warnings, identity: null, event };
  }
  const doc = parsedDoc.doc;
  pushCheck(checks, 'document_json', 'Identity document parses as JSON', true, 'JSON object');

  let docShapeOk = true;
  for (const field of REQUIRED_STRING_FIELDS) {
    if (typeof doc[field] !== 'string' || !doc[field]) {
      docShapeOk = false;
      fail('document_shape', 'Required document fields are present', `Missing ${field}`);
      break;
    }
  }
  if (docShapeOk && doc.type !== IDENTITY_TYPE) {
    docShapeOk = false;
    fail('document_type', 'Document declares bch-nostr-identity v1', `type=${doc.type}`);
  }
  if (docShapeOk && doc.version !== PROTOCOL_VERSION) {
    docShapeOk = false;
    fail('document_version', 'Document version is supported', `version=${doc.version}`);
  }
  if (docShapeOk) {
    pushCheck(checks, 'document_shape', 'Required document fields are present', true, `${doc.type} v${doc.version}`);
  }
  if (!docShapeOk) {
    return { ok: false, checks, errors, warnings, identity: null, event };
  }

  const network = NETWORKS[doc.network] ? doc.network : null;
  if (!network) {
    fail('network', 'Supported BCH network', `Unknown network: ${doc.network}`);
  } else {
    pushCheck(checks, 'network', 'Supported BCH network', true, NETWORKS[network].label);
    if (network === 'testnet') warnings.push('This identity uses BCH testnet; it cannot receive mainnet funds.');
  }

  pushCheck(checks, 'document_nostr_pubkey', 'Document Nostr key equals event signer',
    doc.nostrPublicKey === event.pubkey,
    doc.nostrPublicKey === event.pubkey ? 'Matches event.pubkey' : `Document=${short(doc.nostrPublicKey)} event=${short(event.pubkey)}`);

  const docCreatedAtOk = Number.isInteger(doc.createdAt) && doc.createdAt === event.created_at;
  pushCheck(checks, 'document_created_at', 'Document timestamp equals event.created_at',
    docCreatedAtOk, docCreatedAtOk ? isoFromSeconds(doc.createdAt) : 'Timestamp mismatch');
  if (Number.isInteger(event.created_at) && event.created_at > now + LIMITS.clockSkewSeconds) {
    warnings.push('Event timestamp is in the future relative to this verifier.');
  }

  const binding = parseBindingMessage(doc.bindingMessage);
  if (!binding.ok) {
    fail('binding_format', 'Binding message is canonical', binding.error);
  } else {
    const rebuilt = buildBindingMessage({
      network: binding.fields.network,
      bchAddress: binding.fields.bchAddress,
      bchPublicKey: binding.fields.bchPublicKey,
      nostrPublicKey: binding.fields.nostrPublicKey,
      createdAt: binding.fields.createdAtIso,
    });
    const exact = rebuilt === doc.bindingMessage;
    pushCheck(checks, 'binding_format', 'Binding message is canonical', exact,
      exact ? `${utf8(doc.bindingMessage).length} bytes` : 'Message does not round-trip');
    const fieldsMatch = binding.fields.network === doc.network
      && binding.fields.bchAddress === doc.bchAddress
      && binding.fields.bchPublicKey === doc.bchPublicKey.toLowerCase()
      && binding.fields.nostrPublicKey === doc.nostrPublicKey.toLowerCase()
      && binding.fields.createdAt === doc.createdAt;
    pushCheck(checks, 'binding_fields', 'Binding fields match document fields', fieldsMatch,
      fieldsMatch ? 'All five commitments match' : 'Binding/document field mismatch');
    if (!exact || !fieldsMatch) {
      errors.push('Binding message does not commit to the document fields exactly.');
    }
  }

  if (doc.bchSignatureAlgorithm !== BCH_SIGNATURE_ALGORITHM) {
    fail('bch_algo', 'Supported BCH signature algorithm',
      `Got ${doc.bchSignatureAlgorithm}`);
  } else if (doc.bchMessagePrefix !== BCH_MESSAGE_PREFIX_ID) {
    fail('bch_prefix', 'Standard BCH signed-message prefix',
      `Got ${doc.bchMessagePrefix}`);
  } else if (!network) {
    fail('bch_signature', 'BCH signature verifies', 'Cannot verify without a network');
  } else {
    const bch = verifyBchMessage({
      message: doc.bindingMessage,
      signatureBase64: doc.bchSignature,
      publicKey: doc.bchPublicKey,
      address: doc.bchAddress,
      network,
    });
    pushCheck(checks, 'bch_signature', 'BCH ECDSA signature verifies over binding message',
      bch.ok, bch.ok ? `digest ${short(bch.digestHex, 12, 8)}` : bch.error);
    if (!bch.ok) errors.push(`BCH proof failed: ${bch.error}`);
    if (bch.ok) {
      pushCheck(checks, 'bch_address', 'P2PKH address is derived from the BCH public key', true,
        bch.derivedAddress);
    }
  }

  const separated = !sameUnderlyingKey(doc.bchPublicKey, doc.nostrPublicKey);
  pushCheck(checks, 'key_separation', 'BCH and Nostr keys are distinct',
    separated, separated ? 'Independent key material' : 'Same scalar used for both identities');
  if (!separated) errors.push('BCH and Nostr public keys share the same underlying private key.');

  const tagAddress = getTagValues(event, 'b');
  const tagAddressMirror = getTagValues(event, 'bch');
  const tagPubkey = getTagValues(event, 'bch-pubkey');
  const tagConsistent = tagAddress.length === 1
    && tagAddress[0] === doc.bchAddress
    && (tagAddressMirror.length === 0 || (tagAddressMirror.length === 1 && tagAddressMirror[0] === doc.bchAddress))
    && tagPubkey.length === 1
    && tagPubkey[0].toLowerCase() === doc.bchPublicKey.toLowerCase();
  pushCheck(checks, 'tag_consistency', 'Discovery tags match the signed document',
    tagConsistent, tagConsistent ? 'b + bch + bch-pubkey tags match' : 'Tag/document mismatch');
  if (!tagConsistent) errors.push('Discovery tags must mirror the signed document fields.');

  const address = network ? parseCashAddress(doc.bchAddress, network) : { error: 'No network' };
  if (address.error) {
    fail('address_format', 'CashAddr validates and is canonical', address.error);
  } else {
    pushCheck(checks, 'address_format', 'CashAddr validates and is canonical', true, address.address);
    pushCheck(checks, 'address_network', 'Address network matches document', address.network === network,
      `${address.network} / ${doc.network}`);
  }

  const relayCheck = Array.isArray(doc.relays) && doc.relays.length <= LIMITS.relayCount
    && doc.relays.every((relay) => validateRelayUrl(relay) === relay);
  pushCheck(checks, 'relay_hints', 'Relay hints are well-formed (optional)',
    relayCheck, relayCheck ? `${doc.relays.length} relay(s)` : 'Invalid relay hint list');
  if (!relayCheck) warnings.push('Relay hints are malformed; they are advisory only.');
  if (relayCheck && doc.relays.length === 0) warnings.push('No relay hints in the document.');

  if (doc.displayName !== undefined && (typeof doc.displayName !== 'string' || doc.displayName.length > LIMITS.displayName)) {
    warnings.push('Display name is invalid or too long.');
  }
  if (doc.about !== undefined && (typeof doc.about !== 'string' || doc.about.length > LIMITS.about)) {
    warnings.push('About text is invalid or too long.');
  }

  const expiration = getTagValue(event, 'expiration');
  if (expiration !== undefined) {
    const exp = Number(expiration);
    const valid = Number.isInteger(exp) && exp > now;
    pushCheck(checks, 'expiration', 'NIP-40 expiration has not passed', valid,
      valid ? isoFromSeconds(exp) : `Expired at ${isoFromSeconds(exp)}`);
    if (!valid) errors.push('Identity event is expired.');
  }

  const ok = errors.length === 0 && checks.every((check) => check.ok);
  const identity = {
    identityId: `bchnostr:v1:${event.id}`,
    eventId: event.id,
    npub: npubEncode(event.pubkey),
    nostrPublicKey: event.pubkey,
    bchAddress: doc.bchAddress,
    bchPublicKey: doc.bchPublicKey,
    network: doc.network,
    createdAt: event.created_at,
    createdAtIso: isoFromSeconds(event.created_at),
    bindingDigest: checks.find((check) => check.id === 'bch_signature')?.detail || '',
    displayName: cleanText(doc.displayName, LIMITS.displayName) || null,
    about: cleanText(doc.about, LIMITS.about) || null,
    relays: doc.relays || [],
    doc,
  };
  return { ok, checks, errors, warnings, identity, event };
}

/**
 * Verify a JSON value that may be an event or a wrapper containing an event.
 * Returns a user-facing error instead of throwing for malformed JSON.
 */
export function verifyIdentityJson(input, options = {}) {
  let value = input;
  if (typeof input === 'string') {
    const parsed = safeJsonParse(input);
    if (parsed.error) {
      return {
        ok: false,
        checks: [{ id: 'json', label: 'Input is valid JSON', ok: false, detail: parsed.error }],
        errors: [parsed.error],
        warnings: [],
        identity: null,
        event: null,
      };
    }
    value = parsed.value;
  }
  if (value && typeof value === 'object' && value.event) value = value.event;
  return verifyIdentityEvent(value, options);
}

export function identityAddressFromDoc(doc, network = 'mainnet') {
  return addressFromPublicKey(doc.bchPublicKey, network);
}

export function base64FromBytes(bytes) {
  return bytesToBase64(bytes);
}

export function publicKeyBytes(hex) {
  return hexToBytes(hex);
}
