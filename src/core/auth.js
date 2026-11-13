/**
 * Challenge-response authentication.
 *
 * A relying application creates a random, short-lived challenge. The user
 * responds with two live proofs:
 *   1. a NIP-42-shaped Nostr event signed by the identity's Nostr key;
 *   2. a fresh BCH message signature binding the challenge to the wallet.
 * The verifier also checks that both keys belong to a previously verified
 * BCH-Nostr identity event. Challenges are single-use and never published.
 */
import { finalizeEvent, getEventHash, verifyEvent } from 'nostr-tools/pure';
import {
  AUTH_EVENT_KIND,
  AUTH_TYPE,
  CHALLENGE_TYPE,
  LIMITS,
  PROTOCOL_VERSION,
} from './constants.js';
import { signBchMessage, verifyBchMessage } from './bch.js';
import { parseIdentityDocument, verifyIdentityEvent } from './binding.js';
import {
  isHex,
  isoFromSeconds,
  nowSeconds,
  randomHex,
  safeJsonParse,
  secondsFromIso,
  short,
} from './util.js';

export const AUTH_TITLE = 'BCH-Nostr Authentication';

export function validateDomain(domain) {
  const value = String(domain || '').trim().toLowerCase();
  if (!value || value.length > 253) return null;
  // Hostname, optional port. No scheme, path or spaces.
  if (!/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::[0-9]{1,5})?$/.test(value)) return null;
  return value;
}

export function createAuthChallenge({ domain = 'demo.bch-identity.local', ttlSeconds = 300, now = nowSeconds() } = {}) {
  const cleanDomain = validateDomain(domain);
  if (!cleanDomain) throw new Error('Invalid application domain');
  const challenge = {
    type: CHALLENGE_TYPE,
    version: PROTOCOL_VERSION,
    challenge: randomHex(LIMITS.challengeBytes),
    domain: cleanDomain,
    createdAt: isoFromSeconds(now),
    expiresAt: isoFromSeconds(now + ttlSeconds),
  };
  return challenge;
}

export function parseChallenge(input) {
  let value = input;
  if (typeof input === 'string') {
    const parsed = safeJsonParse(input);
    if (parsed.error) return { ok: false, error: `Challenge is not valid JSON: ${parsed.error}` };
    value = parsed.value;
  }
  if (!value || typeof value !== 'object') return { ok: false, error: 'No challenge object' };
  if (value.type !== CHALLENGE_TYPE || value.version !== PROTOCOL_VERSION) {
    return { ok: false, error: 'Not a supported bch-nostr auth challenge' };
  }
  if (!isHex(value.challenge, LIMITS.challengeBytes)) {
    return { ok: false, error: 'Challenge must be 32-byte hex' };
  }
  if (!validateDomain(value.domain)) return { ok: false, error: 'Challenge domain is invalid' };
  const createdAt = secondsFromIso(value.createdAt);
  const expiresAt = secondsFromIso(value.expiresAt);
  if (createdAt === null || expiresAt === null || expiresAt <= createdAt) {
    return { ok: false, error: 'Challenge timestamps are invalid' };
  }
  return {
    ok: true,
    challenge: {
      type: CHALLENGE_TYPE,
      version: PROTOCOL_VERSION,
      challenge: value.challenge.toLowerCase(),
      domain: validateDomain(value.domain),
      createdAt: value.createdAt,
      expiresAt: value.expiresAt,
      createdAtSeconds: createdAt,
      expiresAtSeconds: expiresAt,
    },
  };
}

export function buildAuthMessage({
  domain,
  challenge,
  identityEventId,
  bchAddress,
  bchPublicKey,
  nostrPublicKey,
  createdAt,
}) {
  const createdAtIso = typeof createdAt === 'number' ? isoFromSeconds(createdAt) : createdAt;
  return [
    AUTH_TITLE,
    `version: ${PROTOCOL_VERSION}`,
    `domain: ${domain}`,
    `challenge: ${challenge}`,
    `identity_event: ${identityEventId}`,
    `bch_address: ${bchAddress}`,
    `bch_public_key: ${bchPublicKey.toLowerCase()}`,
    `nostr_public_key: ${nostrPublicKey.toLowerCase()}`,
    `created_at: ${createdAtIso}`,
  ].join('\n');
}

export function parseAuthMessage(message) {
  if (typeof message !== 'string' || message.length > 4096) {
    return { ok: false, error: 'Auth message is missing or too large' };
  }
  const lines = message.split('\n');
  if (lines.length !== 9 || lines[0] !== AUTH_TITLE) {
    return { ok: false, error: 'Unexpected auth message structure' };
  }
  const names = ['version', 'domain', 'challenge', 'identity_event', 'bch_address', 'bch_public_key', 'nostr_public_key', 'created_at'];
  const fields = {};
  for (let i = 0; i < names.length; i += 1) {
    const prefix = `${names[i]}: `;
    if (!lines[i + 1].startsWith(prefix)) return { ok: false, error: `Missing ${names[i]}` };
    fields[names[i]] = lines[i + 1].slice(prefix.length);
  }
  const createdAtSeconds = secondsFromIso(fields.created_at);
  if (createdAtSeconds === null) return { ok: false, error: 'Invalid created_at' };
  return { ok: true, fields: { ...fields, createdAtSeconds } };
}

/**
 * Produce an authentication response using the holder's two private keys.
 * The response is sent directly to the relying app; it is not published.
 */
export function createAuthResponse({ identityEvent, bchKey, nostrKey, challenge: challengeInput }) {
  const parsedChallenge = parseChallenge(challengeInput);
  if (!parsedChallenge.ok) throw new Error(parsedChallenge.error);
  const challenge = parsedChallenge.challenge;
  const identityCheck = verifyIdentityEvent(identityEvent);
  if (!identityCheck.ok) {
    throw new Error(`Identity event is not valid: ${identityCheck.errors.join('; ') || 'verification failed'}`);
  }
  const parsedDoc = parseIdentityDocument(identityEvent);
  if (!parsedDoc.ok) throw new Error(parsedDoc.error);
  const doc = parsedDoc.doc;
  if (bchKey.publicKeyHex !== doc.bchPublicKey) {
    throw new Error('BCH key does not match the identity event');
  }
  if (nostrKey.publicKey !== doc.nostrPublicKey) {
    throw new Error('Nostr key does not match the identity event');
  }
  const createdAt = nowSeconds();
  const authMessage = buildAuthMessage({
    domain: challenge.domain,
    challenge: challenge.challenge,
    identityEventId: identityEvent.id,
    bchAddress: doc.bchAddress,
    bchPublicKey: doc.bchPublicKey,
    nostrPublicKey: doc.nostrPublicKey,
    createdAt,
  });
  const signed = signBchMessage(authMessage, bchKey.privateKey);
  const auth = {
    type: AUTH_TYPE,
    version: PROTOCOL_VERSION,
    identityEventId: identityEvent.id,
    domain: challenge.domain,
    challenge: challenge.challenge,
    bchAddress: doc.bchAddress,
    bchPublicKey: doc.bchPublicKey,
    bchSignature: signed.signature,
    bchSignatureAlgorithm: 'ecdsa-secp256k1-der-base64',
    bchMessagePrefix: 'bitcoin-signed-message',
    createdAt,
    authMessage,
  };
  const event = finalizeEvent(
    {
      kind: AUTH_EVENT_KIND,
      created_at: createdAt,
      tags: [
        ['challenge', challenge.challenge],
        ['domain', challenge.domain],
        ['b', doc.bchAddress],
        ['p', doc.nostrPublicKey],
        ['client', 'bch-nostr-identity-poc'],
      ],
      content: JSON.stringify(auth),
    },
    nostrKey.secretKey,
  );
  return { event, auth, challenge };
}

/**
 * Verify an authentication response against a verified identity and a
 * challenge. `usedChallenges` should be a Set/array maintained by the app.
 */
export function verifyAuthResponse({
  response,
  identityResult,
  challenge: challengeInput,
  usedChallenges = [],
  now = nowSeconds(),
}) {
  const checks = [];
  const errors = [];
  const add = (id, label, ok, detail) => checks.push({ id, label, ok: Boolean(ok), detail: detail || '' });
  const fail = (id, label, detail) => {
    add(id, label, false, detail);
    errors.push(`${label}: ${detail}`);
  };

  if (!identityResult || !identityResult.ok || !identityResult.identity) {
    fail('identity', 'BCH-Nostr identity is verified', 'Verify the identity event before authenticating');
  } else {
    add('identity', 'BCH-Nostr identity is verified', true, short(identityResult.event.id));
  }
  const identity = identityResult?.identity;

  const challengeParsed = parseChallenge(challengeInput);
  if (!challengeParsed.ok) {
    fail('challenge_format', 'Challenge is well-formed', challengeParsed.error);
    return { ok: false, checks, errors, session: null };
  }
  const challenge = challengeParsed.challenge;
  add('challenge_format', 'Challenge is well-formed', true, `${challenge.domain} / ${short(challenge.challenge, 8, 6)}`);
  if (challenge.expiresAtSeconds <= now) {
    fail('challenge_expiry', 'Challenge has not expired', `Expired at ${challenge.expiresAt}`);
  } else {
    add('challenge_expiry', 'Challenge has not expired', true, challenge.expiresAt);
  }
  const used = usedChallenges instanceof Set ? usedChallenges : new Set(usedChallenges || []);
  if (used.has(challenge.challenge)) {
    fail('challenge_reuse', 'Challenge has not been used before', 'Replay detected');
  } else {
    add('challenge_reuse', 'Challenge has not been used before', true, 'Unused nonce');
  }

  let value = response;
  if (value && typeof value === 'object' && value.event) value = value.event;
  if (typeof value === 'string') {
    const parsed = safeJsonParse(value);
    if (parsed.error) {
      fail('response_json', 'Auth response is valid JSON', parsed.error);
      return { ok: false, checks, errors, session: null };
    }
    value = parsed.value?.event || parsed.value;
  }
  if (!value || typeof value !== 'object') {
    fail('response_json', 'Auth response is valid JSON', 'No event supplied');
    return { ok: false, checks, errors, session: null };
  }
  const event = value;
  if (event.kind !== AUTH_EVENT_KIND) {
    fail('auth_kind', 'NIP-42 authentication event (kind 22242)', `Got kind ${event.kind}`);
  } else {
    add('auth_kind', 'NIP-42 authentication event (kind 22242)', true, 'kind 22242');
  }
  let idOk = false;
  try {
    idOk = getEventHash({
      kind: event.kind,
      pubkey: event.pubkey,
      created_at: event.created_at,
      tags: event.tags,
      content: event.content,
    }) === event.id;
  } catch {
    idOk = false;
  }
  add('auth_event_id', 'Auth event ID matches its content', idOk, idOk ? short(event.id) : 'ID mismatch');
  let sigOk = false;
  try {
    sigOk = idOk && verifyEvent(event);
  } catch {
    sigOk = false;
  }
  add('auth_nostr_signature', 'Auth event Nostr signature verifies', sigOk,
    sigOk ? 'BIP-340 valid' : 'Bad signature');
  if (!sigOk) return { ok: false, checks, errors, session: null };

  const tagChallenge = event.tags?.find((tag) => tag[0] === 'challenge')?.[1];
  const tagDomain = event.tags?.find((tag) => tag[0] === 'domain')?.[1];
  const tagBch = event.tags?.find((tag) => tag[0] === 'b')?.[1];
  add('auth_tag_challenge', 'Challenge tag matches', tagChallenge === challenge.challenge,
    tagChallenge === challenge.challenge ? short(tagChallenge) : 'Mismatch');
  add('auth_tag_domain', 'Domain tag matches', tagDomain === challenge.domain,
    `${tagDomain || 'missing'} / ${challenge.domain}`);
  if (identity) {
    add('auth_pubkey', 'Auth event signer is the identity Nostr key',
      event.pubkey === identity.nostrPublicKey, short(event.pubkey));
    add('auth_bch_tag', 'BCH tag matches the identity', tagBch === identity.bchAddress,
      `${tagBch || 'missing'}`);
  }

  const parsedContent = safeJsonParse(event.content || '');
  if (parsedContent.error) {
    fail('auth_content', 'Auth content is JSON', parsedContent.error);
    return { ok: false, checks, errors, session: null };
  }
  const auth = parsedContent.value;
  const contentOk = auth && auth.type === AUTH_TYPE && auth.version === PROTOCOL_VERSION
    && auth.identityEventId === identity?.eventId
    && auth.domain === challenge.domain
    && auth.challenge === challenge.challenge
    && auth.bchAddress === identity?.bchAddress
    && auth.bchPublicKey === identity?.bchPublicKey
    && auth.createdAt === event.created_at
    && typeof auth.authMessage === 'string';
  add('auth_content', 'Auth content is bound to this identity and challenge', contentOk,
    contentOk ? 'All fields match' : 'Content mismatch');
  if (!contentOk) errors.push('Authentication response content does not match the request.');
  if (identity && event.pubkey !== identity.nostrPublicKey) {
    errors.push('Auth event was signed by a different Nostr key than the identity.');
  }

  const eventAge = Math.abs(now - event.created_at);
  const fresh = Number.isInteger(event.created_at)
    && event.created_at <= now + LIMITS.clockSkewSeconds
    && eventAge <= LIMITS.authWindowSeconds;
  add('auth_freshness', 'Auth event is within the freshness window', fresh,
    fresh ? `${isoFromSeconds(event.created_at)}` : 'Too old or in the future');
  if (!fresh) errors.push('Authentication response is outside the allowed time window.');

  if (identity) {
    const rebuilt = buildAuthMessage({
      domain: challenge.domain,
      challenge: challenge.challenge,
      identityEventId: identity.eventId,
      bchAddress: identity.bchAddress,
      bchPublicKey: identity.bchPublicKey,
      nostrPublicKey: identity.nostrPublicKey,
      createdAt: event.created_at,
    });
    add('auth_message', 'Auth message is canonical and matches', rebuilt === auth?.authMessage,
      rebuilt === auth?.authMessage ? 'Exact match' : 'Message mismatch');
    const bch = verifyBchMessage({
      message: rebuilt,
      signatureBase64: auth?.bchSignature,
      publicKey: identity.bchPublicKey,
      address: identity.bchAddress,
      network: identity.network,
    });
    add('auth_bch_signature', 'Live BCH signature over the challenge', bch.ok,
      bch.ok ? `digest ${short(bch.digestHex, 12, 8)}` : bch.error);
    if (!bch.ok) errors.push(`BCH authentication proof failed: ${bch.error}`);
  }

  const ok = errors.length === 0 && checks.every((check) => check.ok);
  return {
    ok,
    checks,
    errors,
    session: ok ? {
      identityId: identity.identityId,
      npub: identity.npub,
      bchAddress: identity.bchAddress,
      domain: challenge.domain,
      challenge: challenge.challenge,
      authEventId: event.id,
      authenticatedAt: now,
      displayName: identity.displayName,
    } : null,
  };
}
