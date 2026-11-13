/**
 * Third-party attestations: signed statements by a verified BCH-Nostr identity
 * about another BCH-Nostr identity (membership, merchant, skill, vouch).
 *
 * Attestations are ordinary addressable Nostr events. Because the issuer's
 * identity event already binds their Nostr key to their BCH wallet, a Nostr
 * signature attributes the claim; a fresh BCH signature makes the attestation
 * verifiable even before the issuer's identity event is fetched.
 */
import { finalizeEvent, getEventHash, verifyEvent } from 'nostr-tools/pure';
import { npubEncode } from 'nostr-tools/nip19';
import {
  ATTESTATION_EVENT_KIND,
  ATTESTATION_TAG,
  ATTESTATION_TYPE,
  LIMITS,
  PROTOCOL_VERSION,
} from './constants.js';
import { parseCashAddress, signBchMessage, verifyBchMessage } from './bch.js';
import {
  getTagValue,
  parseIdentityDocument,
  validateRelayUrl,
  verifyIdentityEvent,
} from './binding.js';
import {
  cleanText,
  isHex,
  isoFromSeconds,
  nowSeconds,
  safeJsonParse,
  secondsFromIso,
  short,
} from './util.js';

export const ATTESTATION_TITLE = 'BCH-Nostr Attestation';

export function validateSchema(schema) {
  const value = String(schema || '').trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(value)) return null;
  return value;
}

export function buildAttestationMessage({
  issuerIdentityId,
  issuerBchAddress,
  issuerBchPublicKey,
  issuerNostrPublicKey,
  subjectBchAddress,
  subjectNostrPublicKey,
  schema,
  claim,
  createdAt,
}) {
  const createdAtIso = typeof createdAt === 'number' ? isoFromSeconds(createdAt) : createdAt;
  return [
    ATTESTATION_TITLE,
    `version: ${PROTOCOL_VERSION}`,
    `issuer_identity: ${issuerIdentityId}`,
    `issuer_bch_address: ${issuerBchAddress}`,
    `issuer_bch_public_key: ${issuerBchPublicKey.toLowerCase()}`,
    `issuer_nostr_public_key: ${issuerNostrPublicKey.toLowerCase()}`,
    `subject_bch_address: ${subjectBchAddress}`,
    `subject_nostr_public_key: ${subjectNostrPublicKey.toLowerCase()}`,
    `schema: ${schema}`,
    `claim: ${claim}`,
    `created_at: ${createdAtIso}`,
  ].join('\n');
}

export function parseAttestationMessage(message) {
  if (typeof message !== 'string' || message.length > 8192) {
    return { ok: false, error: 'Attestation message is missing or too large' };
  }
  const lines = message.split('\n');
  if (lines.length !== 11 || lines[0] !== ATTESTATION_TITLE) {
    return { ok: false, error: 'Unexpected attestation message structure' };
  }
  const names = [
    'version',
    'issuer_identity',
    'issuer_bch_address',
    'issuer_bch_public_key',
    'issuer_nostr_public_key',
    'subject_bch_address',
    'subject_nostr_public_key',
    'schema',
    'claim',
    'created_at',
  ];
  const fields = {};
  for (let i = 0; i < names.length; i += 1) {
    const prefix = `${names[i]}: `;
    if (!lines[i + 1].startsWith(prefix)) return { ok: false, error: `Missing ${names[i]}` };
    fields[names[i]] = lines[i + 1].slice(prefix.length);
  }
  const createdAt = secondsFromIso(fields.created_at);
  if (createdAt === null) return { ok: false, error: 'Invalid created_at' };
  return { ok: true, fields: { ...fields, createdAt } };
}

export function createAttestation({
  issuerIdentityEvent,
  issuerBchKey,
  issuerNostrKey,
  subjectNostrPublicKey,
  subjectBchAddress,
  schema = 'vouch',
  claim,
  createdAt = nowSeconds(),
}) {
  const issuerCheck = verifyIdentityEvent(issuerIdentityEvent);
  if (!issuerCheck.ok) {
    throw new Error(`Issuer identity is not valid: ${issuerCheck.errors.join('; ') || 'verification failed'}`);
  }
  const docResult = parseIdentityDocument(issuerIdentityEvent);
  if (!docResult.ok) throw new Error(docResult.error);
  const doc = docResult.doc;
  if (issuerNostrKey.publicKey !== doc.nostrPublicKey) throw new Error('Issuer Nostr key mismatch');
  if (issuerBchKey.publicKeyHex !== doc.bchPublicKey) throw new Error('Issuer BCH key mismatch');
  if (!isHex(subjectNostrPublicKey, 32)) throw new Error('Subject Nostr public key must be 32-byte hex');
  const subjectAddress = parseCashAddress(subjectBchAddress);
  if (subjectAddress.error) throw new Error(subjectAddress.error);
  const cleanSchema = validateSchema(schema);
  if (!cleanSchema) throw new Error('Invalid attestation schema');
  const cleanClaim = cleanText(claim, LIMITS.attestationClaim);
  if (!cleanClaim) throw new Error('Attestation claim is empty');
  const message = buildAttestationMessage({
    issuerIdentityId: issuerIdentityEvent.id,
    issuerBchAddress: doc.bchAddress,
    issuerBchPublicKey: doc.bchPublicKey,
    issuerNostrPublicKey: doc.nostrPublicKey,
    subjectBchAddress: subjectAddress.address,
    subjectNostrPublicKey,
    schema: cleanSchema,
    claim: cleanClaim,
    createdAt,
  });
  const signed = signBchMessage(message, issuerBchKey.privateKey);
  const attestation = {
    type: ATTESTATION_TYPE,
    version: PROTOCOL_VERSION,
    issuer: {
      identityEventId: issuerIdentityEvent.id,
      nostrPublicKey: doc.nostrPublicKey,
      bchAddress: doc.bchAddress,
      bchPublicKey: doc.bchPublicKey,
    },
    subject: {
      nostrPublicKey: subjectNostrPublicKey,
      bchAddress: subjectAddress.address,
    },
    schema: cleanSchema,
    claim: cleanClaim,
    createdAt,
    bchSignature: signed.signature,
    bchSignatureAlgorithm: 'ecdsa-secp256k1-der-base64',
    bchMessagePrefix: 'bitcoin-signed-message',
    attestationMessage: message,
  };
  const event = finalizeEvent(
    {
      kind: ATTESTATION_EVENT_KIND,
      created_at: createdAt,
      tags: [
        ['d', `attestation:${npubEncode(subjectNostrPublicKey)}:${cleanSchema}`],
        ['p', subjectNostrPublicKey],
        ['b', subjectAddress.address],
        ['schema', cleanSchema],
        ['t', ATTESTATION_TAG],
        ['client', 'bch-nostr-identity-poc'],
      ],
      content: JSON.stringify(attestation),
    },
    issuerNostrKey.secretKey,
  );
  return { event, attestation };
}

export function verifyAttestation({ event, issuerIdentityResult, expectedSubject } = {}) {
  const checks = [];
  const errors = [];
  const add = (id, label, ok, detail) => checks.push({ id, label, ok: Boolean(ok), detail: detail || '' });
  const fail = (id, label, detail) => {
    add(id, label, false, detail);
    errors.push(`${label}: ${detail}`);
  };
  if (!event || typeof event !== 'object') {
    fail('event', 'Attestation event is an object', 'No event');
    return { ok: false, checks, errors, attestation: null };
  }
  add('event_kind', 'Attestation is a kind-30078 event', event.kind === ATTESTATION_EVENT_KIND,
    `kind ${event.kind}`);
  add('tag', 'Attestation t-tag is present', getTagValue(event, 't') === ATTESTATION_TAG,
    getTagValue(event, 't') || 'missing');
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
  add('event_id', 'Attestation event ID matches content', idOk, idOk ? short(event.id) : 'ID mismatch');
  let sigOk = false;
  try {
    sigOk = idOk && verifyEvent(event);
  } catch {
    sigOk = false;
  }
  add('nostr_signature', 'Issuer Nostr signature verifies', sigOk, sigOk ? 'BIP-340 valid' : 'Bad signature');
  if (!sigOk) return { ok: false, checks, errors, attestation: null };

  const parsed = safeJsonParse(event.content || '');
  if (parsed.error) {
    fail('content', 'Attestation content is JSON', parsed.error);
    return { ok: false, checks, errors, attestation: null };
  }
  const attestation = parsed.value;
  const shapeOk = attestation?.type === ATTESTATION_TYPE
    && attestation?.version === PROTOCOL_VERSION
    && attestation?.issuer && attestation?.subject
    && typeof attestation.claim === 'string'
    && typeof attestation.schema === 'string'
    && isHex(attestation.issuer.nostrPublicKey, 32)
    && isHex(attestation.subject.nostrPublicKey, 32)
    && isHex(attestation.issuer.bchPublicKey, 33)
    && typeof attestation.attestationMessage === 'string';
  add('content', 'Attestation content has required fields', shapeOk,
    shapeOk ? `${attestation.schema}: ${short(attestation.claim, 30, 10)}` : 'Malformed content');
  if (!shapeOk) {
    return { ok: false, checks, errors, attestation: null };
  }
  add('issuer_signer', 'Attestation signer is the issuer Nostr key',
    event.pubkey === attestation.issuer.nostrPublicKey, short(event.pubkey));
  add('subject_tags', 'Subject p/bch tags match content',
    getTagValue(event, 'p') === attestation.subject.nostrPublicKey
    && getTagValue(event, 'b') === attestation.subject.bchAddress,
    `${short(attestation.subject.nostrPublicKey)} / ${short(attestation.subject.bchAddress, 14, 8)}`);
  add('schema_tag', 'schema tag matches content',
    getTagValue(event, 'schema') === attestation.schema, attestation.schema);
  add('timestamp', 'createdAt matches event.created_at',
    attestation.createdAt === event.created_at, isoFromSeconds(event.created_at));
  if (expectedSubject) {
    const expectedNpub = typeof expectedSubject === 'string'
      ? expectedSubject
      : expectedSubject.nostrPublicKey;
    const expectedAddress = typeof expectedSubject === 'object'
      ? expectedSubject.bchAddress
      : undefined;
    add('expected_subject', 'Attestation subject is the expected identity',
      attestation.subject.nostrPublicKey === expectedNpub
      && (!expectedAddress || attestation.subject.bchAddress === expectedAddress),
      short(attestation.subject.nostrPublicKey));
  }

  if (!issuerIdentityResult?.ok) {
    fail('issuer_identity', 'Issuer has a verified BCH-Nostr identity',
      'Fetch and verify the issuer identity event to complete verification');
  } else {
    const issuer = issuerIdentityResult.identity;
    const issuerMatch = attestation.issuer.identityEventId === issuer.eventId
      && attestation.issuer.nostrPublicKey === issuer.nostrPublicKey
      && attestation.issuer.bchAddress === issuer.bchAddress
      && attestation.issuer.bchPublicKey === issuer.bchPublicKey;
    add('issuer_identity', 'Issuer identity event matches attestation', issuerMatch,
      issuerMatch ? short(issuer.eventId) : 'Issuer fields do not match');
    if (!issuerMatch) errors.push('Attestation issuer does not match the supplied identity event.');
    const rebuilt = buildAttestationMessage({
      issuerIdentityId: attestation.issuer.identityEventId,
      issuerBchAddress: attestation.issuer.bchAddress,
      issuerBchPublicKey: attestation.issuer.bchPublicKey,
      issuerNostrPublicKey: attestation.issuer.nostrPublicKey,
      subjectBchAddress: attestation.subject.bchAddress,
      subjectNostrPublicKey: attestation.subject.nostrPublicKey,
      schema: attestation.schema,
      claim: attestation.claim,
      createdAt: attestation.createdAt,
    });
    add('attestation_message', 'Attestation message matches canonical form',
      rebuilt === attestation.attestationMessage,
      rebuilt === attestation.attestationMessage ? 'Exact match' : 'Message mismatch');
    const bch = verifyBchMessage({
      message: rebuilt,
      signatureBase64: attestation.bchSignature,
      publicKey: issuer.bchPublicKey,
      address: issuer.bchAddress,
      network: issuer.network,
    });
    add('issuer_bch_signature', 'Issuer BCH signature verifies', bch.ok,
      bch.ok ? `digest ${short(bch.digestHex, 12, 8)}` : bch.error);
    if (!bch.ok) errors.push(`Attestation BCH proof failed: ${bch.error}`);
  }
  const ok = errors.length === 0 && checks.every((check) => check.ok);
  return {
    ok,
    checks,
    errors,
    attestation: ok ? {
      eventId: event.id,
      schema: attestation.schema,
      claim: attestation.claim,
      issuerNpub: npubEncode(attestation.issuer.nostrPublicKey),
      issuerBchAddress: attestation.issuer.bchAddress,
      subjectNpub: npubEncode(attestation.subject.nostrPublicKey),
      subjectBchAddress: attestation.subject.bchAddress,
      createdAt: event.created_at,
      createdAtIso: isoFromSeconds(event.created_at),
    } : null,
  };
}

export function attestationDeeplink(event) {
  return `nostr:${event.id}`;
}

export function validateAttestationRelay(relay) {
  return validateRelayUrl(relay);
}
