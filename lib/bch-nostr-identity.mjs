// src/core/constants.js
var PROTOCOL_NAME = "bch-nostr-identity";
var PROTOCOL_VERSION = 1;
var IDENTITY_EVENT_KIND = 30078;
var IDENTITY_D_TAG = "bch-identity";
var IDENTITY_TAG = "bch-nostr-identity";
var AUTH_EVENT_KIND = 22242;
var ATTESTATION_EVENT_KIND = 30078;
var ATTESTATION_TAG = "bch-nostr-attestation";
var BCH_MESSAGE_MAGIC = "Bitcoin Signed Message:\n";
var BCH_SIGNATURE_ALGORITHM = "ecdsa-secp256k1-der-base64";
var BCH_MESSAGE_PREFIX_ID = "bitcoin-signed-message";
var IDENTITY_TYPE = "bch-nostr-identity";
var AUTH_TYPE = "bch-nostr-auth-response";
var CHALLENGE_TYPE = "bch-nostr-auth-challenge";
var ATTESTATION_TYPE = "bch-nostr-attestation";
var NETWORKS = {
  mainnet: {
    id: "mainnet",
    label: "BCH mainnet",
    cashAddressPrefix: "bitcoincash",
    wifType: "mainnet",
    explorer: "https://explorer.bitcoin.com/address/"
  },
  testnet: {
    id: "testnet",
    label: "BCH testnet",
    cashAddressPrefix: "bchtest",
    wifType: "testnet",
    explorer: "https://explorer.bitcoin.com/address/"
  }
};
var DEFAULT_RELAYS = [
  "wss://relay.damus.io",
  "wss://nos.lol",
  "wss://relay.primal.net"
];
var LOCAL_RELAY = "ws://127.0.0.1:7799";
var LIMITS = {
  bindingMessageBytes: 4096,
  contentBytes: 16384,
  displayName: 64,
  about: 280,
  relayCount: 12,
  relayUrlLength: 256,
  challengeBytes: 32,
  authWindowSeconds: 300,
  clockSkewSeconds: 600,
  eventFutureSeconds: 600,
  attestationClaim: 512
};
var KIND_LABELS = {
  [IDENTITY_EVENT_KIND]: "NIP-78 identity document",
  [AUTH_EVENT_KIND]: "NIP-42 authentication response"
};

// src/core/util.js
var nowSeconds = () => Math.floor(Date.now() / 1e3);
var isoFromSeconds = (seconds) => new Date(seconds * 1e3).toISOString();
function secondsFromIso(iso) {
  if (typeof iso !== "string") return null;
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return null;
  if (ms % 1e3 !== 0) return null;
  return Math.floor(ms / 1e3);
}
function cleanText(value, maxLength) {
  if (value === void 0 || value === null) return void 0;
  const text = String(value).replace(/[\u0000-\u001f\u007f]/g, " ").trim();
  if (!text) return void 0;
  return text.slice(0, maxLength);
}
function isHex(value, bytes) {
  if (typeof value !== "string") return false;
  if (bytes !== void 0 && value.length !== bytes * 2) return false;
  return /^[0-9a-fA-F]*$/.test(value) && value.length % 2 === 0;
}
function randomHex(bytes = 32) {
  const data = new Uint8Array(bytes);
  globalThis.crypto.getRandomValues(data);
  return [...data].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function bytesToHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function hexToBytes(hex) {
  if (!isHex(hex)) throw new Error("Invalid hex string");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}
function bytesToBase64(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}
function base64ToBytes(value) {
  if (typeof value !== "string") throw new Error("Expected base64 string");
  const binary = atob(value);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}
function utf8(text) {
  return new TextEncoder().encode(text);
}
function short(value, head = 10, tail = 6) {
  if (typeof value !== "string") return "";
  if (value.length <= head + tail + 1) return value;
  return `${value.slice(0, head)}\u2026${value.slice(-tail)}`;
}
function unixNowIso() {
  return isoFromSeconds(nowSeconds());
}
function stableJson(value) {
  return JSON.stringify(value);
}
function safeJsonParse(text) {
  try {
    return { value: JSON.parse(text), error: null };
  } catch (error) {
    return { value: null, error: error instanceof Error ? error.message : String(error) };
  }
}
function clamp(value, min, max) {
  return Math.min(max, Math.max(min, value));
}
function withTimeout(promise, ms, message = "Timed out") {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(message)), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

// src/core/bch.js
import {
  decodeCashAddress,
  decodePrivateKeyWif,
  encodeCashAddress,
  encodePrivateKeyWif,
  hash256,
  privateKeyToP2pkhCashAddress,
  publicKeyToP2pkhCashAddress,
  secp256k1 as secp256k1Promise
} from "@bitauth/libauth";
var secp = await secp256k1Promise;
var ADDRESS_NETWORKS = {
  bitcoincash: "mainnet",
  bchtest: "testnet"
};
var CRC_VARINT = (value) => {
  if (value < 253) return Uint8Array.of(value);
  if (value <= 65535) {
    return Uint8Array.of(253, value & 255, value >> 8 & 255);
  }
  return Uint8Array.of(
    254,
    value & 255,
    value >> 8 & 255,
    value >> 16 & 255,
    value >> 24 & 255
  );
};
function concatBytes(...parts) {
  const total = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}
function bitcoinMessageHash(message) {
  const body = typeof message === "string" ? utf8(message) : message;
  return hash256(
    concatBytes(
      Uint8Array.of(24),
      utf8(BCH_MESSAGE_MAGIC),
      CRC_VARINT(body.length),
      body
    )
  );
}
function networkConfig(network = "mainnet") {
  const config = NETWORKS[network];
  if (!config) throw new Error(`Unsupported BCH network: ${network}`);
  return config;
}
function validateBchPrivateKey(privateKey) {
  if (!(privateKey instanceof Uint8Array) || privateKey.length !== 32) return false;
  return secp.validatePrivateKey(privateKey);
}
function generateBchKey(network = "mainnet") {
  for (let attempt = 0; attempt < 32; attempt += 1) {
    const privateKey = new Uint8Array(32);
    globalThis.crypto.getRandomValues(privateKey);
    if (validateBchPrivateKey(privateKey)) {
      return bchKeyFromPrivate(privateKey, network);
    }
  }
  throw new Error("Unable to generate a valid BCH private key");
}
function bchKeyFromPrivate(privateKey, network = "mainnet") {
  if (!validateBchPrivateKey(privateKey)) throw new Error("Invalid BCH private key");
  const config = networkConfig(network);
  const publicKey = secp.derivePublicKeyCompressed(privateKey);
  if (typeof publicKey === "string") throw new Error(publicKey);
  const addressResult = publicKeyToP2pkhCashAddress({
    publicKey,
    prefix: config.cashAddressPrefix
  });
  if (typeof addressResult === "string") throw new Error(addressResult);
  return {
    network,
    privateKey,
    privateKeyHex: bytesToHex(privateKey),
    wif: encodePrivateKeyWif(privateKey, config.wifType),
    publicKey,
    publicKeyHex: bytesToHex(publicKey),
    address: addressResult.address
  };
}
function importBchWif(wif, network = "mainnet") {
  const decoded = decodePrivateKeyWif(String(wif || "").trim());
  if (typeof decoded === "string") throw new Error(`Invalid WIF: ${decoded}`);
  const expected = networkConfig(network).wifType;
  if (decoded.type !== expected) {
    throw new Error(`WIF is ${decoded.type}; expected ${expected} for ${network}`);
  }
  return bchKeyFromPrivate(decoded.privateKey, network);
}
function parseCashAddress(address, expectedNetwork) {
  if (typeof address !== "string") return { error: "Address must be a string" };
  const trimmed = address.trim();
  if (!trimmed || trimmed.length > 128) return { error: "Invalid address length" };
  const full = trimmed.includes(":") ? trimmed : `bitcoincash:${trimmed}`;
  let decoded;
  try {
    decoded = decodeCashAddress(full);
  } catch (error) {
    return { error: error instanceof Error ? error.message : String(error) };
  }
  if (typeof decoded === "string" || !decoded) {
    return { error: `Invalid CashAddr: ${decoded || "unknown error"}` };
  }
  const network = ADDRESS_NETWORKS[decoded.prefix];
  if (!network) return { error: `Unsupported address prefix: ${decoded.prefix}` };
  if (expectedNetwork && network !== expectedNetwork) {
    return { error: `Address is ${network}, expected ${expectedNetwork}` };
  }
  if (decoded.type !== "p2pkh") {
    return { error: `Only P2PKH addresses are supported in this PoC (got ${decoded.type})` };
  }
  const canonical = encodeCashAddress({
    prefix: decoded.prefix,
    payload: decoded.payload,
    type: decoded.type
  });
  if (typeof canonical === "string") return { error: canonical };
  return {
    address: canonical.address,
    network,
    prefix: decoded.prefix,
    payloadHex: bytesToHex(decoded.payload),
    type: decoded.type
  };
}
function addressFromPublicKey(publicKey, network = "mainnet") {
  const key = typeof publicKey === "string" ? hexToBytes(publicKey) : publicKey;
  if (!(key instanceof Uint8Array) || key.length !== 33 || ![2, 3].includes(key[0])) {
    throw new Error("A compressed 33-byte secp256k1 public key is required");
  }
  if (!secp.validatePublicKey(key)) throw new Error("Invalid BCH public key");
  const address = publicKeyToP2pkhCashAddress({
    publicKey: key,
    prefix: networkConfig(network).cashAddressPrefix
  });
  if (typeof address === "string") throw new Error(address);
  return address.address;
}
function bchAddressFromPrivateKey(privateKey, network = "mainnet") {
  const prefix = networkConfig(network).cashAddressPrefix;
  const address = privateKeyToP2pkhCashAddress({ privateKey, prefix });
  if (typeof address === "string") throw new Error(address);
  return address.address;
}
function signBchMessage(message, privateKey) {
  if (!validateBchPrivateKey(privateKey)) throw new Error("Invalid BCH private key");
  const digest = bitcoinMessageHash(message);
  const signature = secp.signMessageHashDER(privateKey, digest);
  if (typeof signature === "string") throw new Error(signature);
  if (!secp.verifySignatureDER(signature, secp.derivePublicKeyCompressed(privateKey), digest)) {
    throw new Error("BCH signature self-check failed");
  }
  return {
    signature: bytesToBase64(signature),
    signatureHex: bytesToHex(signature),
    digestHex: bytesToHex(digest),
    digest
  };
}
function verifyBchMessage({
  message,
  signatureBase64,
  publicKey,
  address,
  network = "mainnet"
}) {
  try {
    const key = typeof publicKey === "string" ? hexToBytes(publicKey) : publicKey;
    if (!(key instanceof Uint8Array) || key.length !== 33 || ![2, 3].includes(key[0])) {
      return { ok: false, error: "Public key must be compressed (33 bytes)" };
    }
    if (!secp.validatePublicKey(key)) return { ok: false, error: "Invalid BCH public key" };
    const signature = base64ToBytes(signatureBase64);
    if (signature.length < 8 || signature.length > 72) {
      return { ok: false, error: "Signature length is not valid DER" };
    }
    const digest = bitcoinMessageHash(message);
    if (!secp.verifySignatureDER(signature, key, digest)) {
      return { ok: false, error: "ECDSA signature does not verify" };
    }
    const derived = addressFromPublicKey(key, network);
    const parsed = parseCashAddress(address, network);
    if (parsed.error) return { ok: false, error: parsed.error, derivedAddress: derived };
    if (parsed.address !== derived) {
      return {
        ok: false,
        error: "Address does not match the BCH public key",
        derivedAddress: derived,
        claimedAddress: parsed.address
      };
    }
    return {
      ok: true,
      derivedAddress: derived,
      digestHex: bytesToHex(digest),
      publicKeyHex: bytesToHex(key)
    };
  } catch (error) {
    return { ok: false, error: error instanceof Error ? error.message : String(error) };
  }
}
function sameUnderlyingKey(bchPublicKeyHex, nostrPublicKeyHex) {
  if (!isHex(bchPublicKeyHex, 33) || !isHex(nostrPublicKeyHex, 32)) return false;
  return bchPublicKeyHex.slice(2).toLowerCase() === nostrPublicKeyHex.toLowerCase();
}

// src/core/binding.js
import {
  getEventHash,
  getPublicKey,
  finalizeEvent,
  verifyEvent
} from "nostr-tools/pure";
import { npubEncode } from "nostr-tools/nip19";
var BINDING_TITLE = "BCH-Nostr Identity Binding";
function validateNostrSecretKey(secretKey) {
  if (!(secretKey instanceof Uint8Array) || secretKey.length !== 32) return false;
  try {
    getPublicKey(secretKey);
    return true;
  } catch {
    return false;
  }
}
function nostrPublicKeyFromSecret(secretKey) {
  if (!validateNostrSecretKey(secretKey)) throw new Error("Invalid Nostr secret key");
  return getPublicKey(secretKey);
}
function buildBindingMessage({
  network,
  bchAddress,
  bchPublicKey,
  nostrPublicKey,
  createdAt
}) {
  const createdAtIso = typeof createdAt === "number" ? isoFromSeconds(createdAt) : createdAt;
  return [
    BINDING_TITLE,
    `version: ${PROTOCOL_VERSION}`,
    `network: ${network}`,
    `bch_address: ${bchAddress}`,
    `bch_public_key: ${bchPublicKey.toLowerCase()}`,
    `nostr_public_key: ${nostrPublicKey.toLowerCase()}`,
    `created_at: ${createdAtIso}`
  ].join("\n");
}
function parseBindingMessage(message) {
  if (typeof message !== "string") return { ok: false, error: "Binding message must be text" };
  if (utf8(message).length > LIMITS.bindingMessageBytes) {
    return { ok: false, error: "Binding message is too large" };
  }
  if (message.includes("\r")) return { ok: false, error: "Binding message must use LF newlines" };
  const lines = message.split("\n");
  if (lines.length !== 7 || lines[0] !== BINDING_TITLE) {
    return { ok: false, error: "Unexpected binding message structure" };
  }
  const expected = [
    "version",
    "network",
    "bch_address",
    "bch_public_key",
    "nostr_public_key",
    "created_at"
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
    return { ok: false, error: "BCH public key must be 33-byte hex" };
  }
  if (!isHex(fields.nostr_public_key, 32)) {
    return { ok: false, error: "Nostr public key must be 32-byte hex" };
  }
  const createdAt = secondsFromIso(fields.created_at);
  if (createdAt === null) {
    return { ok: false, error: "created_at must be a second-aligned ISO timestamp" };
  }
  const address = parseCashAddress(fields.bch_address, fields.network);
  if (address.error) return { ok: false, error: address.error };
  if (address.address !== fields.bch_address) {
    return { ok: false, error: "BCH address is not in canonical CashAddr form" };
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
      createdAtIso: fields.created_at
    }
  };
}
function buildIdentityTags(doc) {
  return [
    ["d", IDENTITY_D_TAG],
    // NIP-01 only requires relays to index single-letter tags, so `b` is the
    // address lookup key. `bch` is kept as a human-readable mirror but is not
    // used for discovery filters.
    ["b", doc.bchAddress],
    ["bch", doc.bchAddress],
    ["bch-pubkey", doc.bchPublicKey],
    ["t", IDENTITY_TAG],
    ["client", "bch-nostr-identity-poc"]
  ];
}
function createIdentity({
  bchPrivateKey,
  nostrSecretKey,
  network = "mainnet",
  createdAt = nowSeconds(),
  relays = [],
  displayName,
  about,
  allowInsecureKeyReuse = false
}) {
  if (!NETWORKS[network]) throw new Error(`Unsupported network: ${network}`);
  const bch = bchKeyFromPrivate(bchPrivateKey, network);
  if (!validateNostrSecretKey(nostrSecretKey)) throw new Error("Invalid Nostr secret key");
  const nostrPublicKey = nostrPublicKeyFromSecret(nostrSecretKey);
  if (!allowInsecureKeyReuse && sameUnderlyingKey(bch.publicKeyHex, nostrPublicKey)) {
    throw new Error("Refusing to use the same key material for BCH and Nostr");
  }
  const createdAtIso = isoFromSeconds(createdAt);
  const bindingMessage = buildBindingMessage({
    network,
    bchAddress: bch.address,
    bchPublicKey: bch.publicKeyHex,
    nostrPublicKey,
    createdAt: createdAtIso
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
    relays: normalizeRelayList(relays)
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
      content: JSON.stringify(doc)
    },
    nostrSecretKey
  );
  return { bch, nostr: { secretKey: nostrSecretKey, publicKey: nostrPublicKey }, doc, event };
}
function normalizeRelayList(relays) {
  if (!Array.isArray(relays)) return [];
  const out = [];
  for (const raw of relays) {
    const url = validateRelayUrl(raw);
    if (url && !out.includes(url)) out.push(url);
    if (out.length >= LIMITS.relayCount) break;
  }
  return out;
}
function validateRelayUrl(raw) {
  if (typeof raw !== "string") return null;
  const value = raw.trim();
  if (!value || value.length > LIMITS.relayUrlLength) return null;
  try {
    const url = new URL(value);
    if (!["ws:", "wss:"].includes(url.protocol)) return null;
    if (url.username || url.password || url.search || url.hash) return null;
    if (!url.hostname) return null;
    return url.href.replace(/\/$/, "");
  } catch {
    return null;
  }
}
function getTagValues(event, name) {
  if (!event || !Array.isArray(event.tags)) return [];
  return event.tags.filter((tag) => Array.isArray(tag) && tag[0] === name && typeof tag[1] === "string").map((tag) => tag[1]);
}
function getTagValue(event, name) {
  return getTagValues(event, name)[0];
}
function parseIdentityDocument(event) {
  if (!event || typeof event.content !== "string") {
    return { ok: false, error: "Event has no content" };
  }
  if (utf8(event.content).length > LIMITS.contentBytes) {
    return { ok: false, error: "Event content is too large" };
  }
  const parsed = safeJsonParse(event.content);
  if (parsed.error) return { ok: false, error: `Content is not JSON: ${parsed.error}` };
  const doc = parsed.value;
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
    return { ok: false, error: "Identity document must be a JSON object" };
  }
  return { ok: true, doc };
}
var REQUIRED_STRING_FIELDS = [
  "type",
  "network",
  "bchAddress",
  "bchPublicKey",
  "nostrPublicKey",
  "bindingMessage",
  "bchSignature",
  "bchSignatureAlgorithm",
  "bchMessagePrefix"
];
function pushCheck(checks, id, label, ok, detail) {
  checks.push({ id, label, ok: Boolean(ok), detail: detail ? String(detail) : "" });
  return Boolean(ok);
}
function verifyIdentityEvent(event, options = {}) {
  const now = options.now ?? nowSeconds();
  const checks = [];
  const errors = [];
  const warnings = [];
  const fail = (id, label, detail) => {
    pushCheck(checks, id, label, false, detail);
    errors.push(`${label}: ${detail}`);
    return false;
  };
  if (!event || typeof event !== "object") {
    fail("event_json", "Event is a JSON object", "No event supplied");
    return { ok: false, checks, errors, warnings, identity: null, event: null };
  }
  if (event.kind !== IDENTITY_EVENT_KIND) {
    fail("event_kind", "NIP-78 identity event (kind 30078)", `Got kind ${event.kind}`);
  } else {
    pushCheck(checks, "event_kind", "NIP-78 identity event (kind 30078)", true, "kind 30078");
  }
  if (typeof event.content !== "string" || utf8(event.content).length > LIMITS.contentBytes) {
    fail("content_size", "Content is bounded JSON text", "Missing or oversized content");
  } else {
    pushCheck(checks, "content_size", "Content is bounded JSON text", true, `${utf8(event.content).length} bytes`);
  }
  const dTags = getTagValues(event, "d");
  if (dTags.length !== 1 || dTags[0] !== IDENTITY_D_TAG) {
    fail("d_tag", "Addressable event uses d=bch-identity", `d tags: ${JSON.stringify(dTags)}`);
  } else {
    pushCheck(checks, "d_tag", "Addressable event uses d=bch-identity", true, IDENTITY_D_TAG);
  }
  let eventIdOk = false;
  try {
    eventIdOk = typeof event.id === "string" && getEventHash({
      kind: event.kind,
      pubkey: event.pubkey,
      created_at: event.created_at,
      tags: event.tags,
      content: event.content
    }) === event.id;
  } catch (error) {
    eventIdOk = false;
  }
  pushCheck(
    checks,
    "event_id",
    "Nostr event ID matches SHA-256 commitment",
    eventIdOk,
    eventIdOk ? short(event.id) : "Event ID does not match content"
  );
  if (!eventIdOk) errors.push("Nostr event ID does not match the signed content.");
  let nostrSignatureOk = false;
  if (eventIdOk) {
    try {
      nostrSignatureOk = verifyEvent(event);
    } catch {
      nostrSignatureOk = false;
    }
  }
  pushCheck(
    checks,
    "nostr_signature",
    "Nostr Schnorr signature verifies",
    nostrSignatureOk,
    nostrSignatureOk ? "BIP-340 signature valid" : "Bad or missing event signature"
  );
  if (!nostrSignatureOk) {
    errors.push("Nostr event signature is invalid.");
    return { ok: false, checks, errors, warnings, identity: null, event };
  }
  if (!isHex(event.pubkey, 32)) {
    fail("nostr_pubkey", "Nostr public key is 32-byte hex", String(event.pubkey));
  } else {
    pushCheck(checks, "nostr_pubkey", "Nostr public key is 32-byte hex", true, short(event.pubkey));
  }
  const parsedDoc = parseIdentityDocument(event);
  if (!parsedDoc.ok) {
    fail("document_json", "Identity document parses as JSON", parsedDoc.error);
    return { ok: false, checks, errors, warnings, identity: null, event };
  }
  const doc = parsedDoc.doc;
  pushCheck(checks, "document_json", "Identity document parses as JSON", true, "JSON object");
  let docShapeOk = true;
  for (const field of REQUIRED_STRING_FIELDS) {
    if (typeof doc[field] !== "string" || !doc[field]) {
      docShapeOk = false;
      fail("document_shape", "Required document fields are present", `Missing ${field}`);
      break;
    }
  }
  if (docShapeOk && doc.type !== IDENTITY_TYPE) {
    docShapeOk = false;
    fail("document_type", "Document declares bch-nostr-identity v1", `type=${doc.type}`);
  }
  if (docShapeOk && doc.version !== PROTOCOL_VERSION) {
    docShapeOk = false;
    fail("document_version", "Document version is supported", `version=${doc.version}`);
  }
  if (docShapeOk) {
    pushCheck(checks, "document_shape", "Required document fields are present", true, `${doc.type} v${doc.version}`);
  }
  if (!docShapeOk) {
    return { ok: false, checks, errors, warnings, identity: null, event };
  }
  const network = NETWORKS[doc.network] ? doc.network : null;
  if (!network) {
    fail("network", "Supported BCH network", `Unknown network: ${doc.network}`);
  } else {
    pushCheck(checks, "network", "Supported BCH network", true, NETWORKS[network].label);
    if (network === "testnet") warnings.push("This identity uses BCH testnet; it cannot receive mainnet funds.");
  }
  pushCheck(
    checks,
    "document_nostr_pubkey",
    "Document Nostr key equals event signer",
    doc.nostrPublicKey === event.pubkey,
    doc.nostrPublicKey === event.pubkey ? "Matches event.pubkey" : `Document=${short(doc.nostrPublicKey)} event=${short(event.pubkey)}`
  );
  const docCreatedAtOk = Number.isInteger(doc.createdAt) && doc.createdAt === event.created_at;
  pushCheck(
    checks,
    "document_created_at",
    "Document timestamp equals event.created_at",
    docCreatedAtOk,
    docCreatedAtOk ? isoFromSeconds(doc.createdAt) : "Timestamp mismatch"
  );
  if (Number.isInteger(event.created_at) && event.created_at > now + LIMITS.clockSkewSeconds) {
    warnings.push("Event timestamp is in the future relative to this verifier.");
  }
  const binding = parseBindingMessage(doc.bindingMessage);
  if (!binding.ok) {
    fail("binding_format", "Binding message is canonical", binding.error);
  } else {
    const rebuilt = buildBindingMessage({
      network: binding.fields.network,
      bchAddress: binding.fields.bchAddress,
      bchPublicKey: binding.fields.bchPublicKey,
      nostrPublicKey: binding.fields.nostrPublicKey,
      createdAt: binding.fields.createdAtIso
    });
    const exact = rebuilt === doc.bindingMessage;
    pushCheck(
      checks,
      "binding_format",
      "Binding message is canonical",
      exact,
      exact ? `${utf8(doc.bindingMessage).length} bytes` : "Message does not round-trip"
    );
    const fieldsMatch = binding.fields.network === doc.network && binding.fields.bchAddress === doc.bchAddress && binding.fields.bchPublicKey === doc.bchPublicKey.toLowerCase() && binding.fields.nostrPublicKey === doc.nostrPublicKey.toLowerCase() && binding.fields.createdAt === doc.createdAt;
    pushCheck(
      checks,
      "binding_fields",
      "Binding fields match document fields",
      fieldsMatch,
      fieldsMatch ? "All five commitments match" : "Binding/document field mismatch"
    );
    if (!exact || !fieldsMatch) {
      errors.push("Binding message does not commit to the document fields exactly.");
    }
  }
  if (doc.bchSignatureAlgorithm !== BCH_SIGNATURE_ALGORITHM) {
    fail(
      "bch_algo",
      "Supported BCH signature algorithm",
      `Got ${doc.bchSignatureAlgorithm}`
    );
  } else if (doc.bchMessagePrefix !== BCH_MESSAGE_PREFIX_ID) {
    fail(
      "bch_prefix",
      "Standard BCH signed-message prefix",
      `Got ${doc.bchMessagePrefix}`
    );
  } else if (!network) {
    fail("bch_signature", "BCH signature verifies", "Cannot verify without a network");
  } else {
    const bch = verifyBchMessage({
      message: doc.bindingMessage,
      signatureBase64: doc.bchSignature,
      publicKey: doc.bchPublicKey,
      address: doc.bchAddress,
      network
    });
    pushCheck(
      checks,
      "bch_signature",
      "BCH ECDSA signature verifies over binding message",
      bch.ok,
      bch.ok ? `digest ${short(bch.digestHex, 12, 8)}` : bch.error
    );
    if (!bch.ok) errors.push(`BCH proof failed: ${bch.error}`);
    if (bch.ok) {
      pushCheck(
        checks,
        "bch_address",
        "P2PKH address is derived from the BCH public key",
        true,
        bch.derivedAddress
      );
    }
  }
  const separated = !sameUnderlyingKey(doc.bchPublicKey, doc.nostrPublicKey);
  pushCheck(
    checks,
    "key_separation",
    "BCH and Nostr keys are distinct",
    separated,
    separated ? "Independent key material" : "Same scalar used for both identities"
  );
  if (!separated) errors.push("BCH and Nostr public keys share the same underlying private key.");
  const tagAddress = getTagValues(event, "b");
  const tagAddressMirror = getTagValues(event, "bch");
  const tagPubkey = getTagValues(event, "bch-pubkey");
  const tagConsistent = tagAddress.length === 1 && tagAddress[0] === doc.bchAddress && (tagAddressMirror.length === 0 || tagAddressMirror.length === 1 && tagAddressMirror[0] === doc.bchAddress) && tagPubkey.length === 1 && tagPubkey[0].toLowerCase() === doc.bchPublicKey.toLowerCase();
  pushCheck(
    checks,
    "tag_consistency",
    "Discovery tags match the signed document",
    tagConsistent,
    tagConsistent ? "b + bch + bch-pubkey tags match" : "Tag/document mismatch"
  );
  if (!tagConsistent) errors.push("Discovery tags must mirror the signed document fields.");
  const address = network ? parseCashAddress(doc.bchAddress, network) : { error: "No network" };
  if (address.error) {
    fail("address_format", "CashAddr validates and is canonical", address.error);
  } else {
    pushCheck(checks, "address_format", "CashAddr validates and is canonical", true, address.address);
    pushCheck(
      checks,
      "address_network",
      "Address network matches document",
      address.network === network,
      `${address.network} / ${doc.network}`
    );
  }
  const relayCheck = Array.isArray(doc.relays) && doc.relays.length <= LIMITS.relayCount && doc.relays.every((relay) => validateRelayUrl(relay) === relay);
  pushCheck(
    checks,
    "relay_hints",
    "Relay hints are well-formed (optional)",
    relayCheck,
    relayCheck ? `${doc.relays.length} relay(s)` : "Invalid relay hint list"
  );
  if (!relayCheck) warnings.push("Relay hints are malformed; they are advisory only.");
  if (relayCheck && doc.relays.length === 0) warnings.push("No relay hints in the document.");
  if (doc.displayName !== void 0 && (typeof doc.displayName !== "string" || doc.displayName.length > LIMITS.displayName)) {
    warnings.push("Display name is invalid or too long.");
  }
  if (doc.about !== void 0 && (typeof doc.about !== "string" || doc.about.length > LIMITS.about)) {
    warnings.push("About text is invalid or too long.");
  }
  const expiration = getTagValue(event, "expiration");
  if (expiration !== void 0) {
    const exp = Number(expiration);
    const valid = Number.isInteger(exp) && exp > now;
    pushCheck(
      checks,
      "expiration",
      "NIP-40 expiration has not passed",
      valid,
      valid ? isoFromSeconds(exp) : `Expired at ${isoFromSeconds(exp)}`
    );
    if (!valid) errors.push("Identity event is expired.");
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
    bindingDigest: checks.find((check) => check.id === "bch_signature")?.detail || "",
    displayName: cleanText(doc.displayName, LIMITS.displayName) || null,
    about: cleanText(doc.about, LIMITS.about) || null,
    relays: doc.relays || [],
    doc
  };
  return { ok, checks, errors, warnings, identity, event };
}
function verifyIdentityJson(input, options = {}) {
  let value = input;
  if (typeof input === "string") {
    const parsed = safeJsonParse(input);
    if (parsed.error) {
      return {
        ok: false,
        checks: [{ id: "json", label: "Input is valid JSON", ok: false, detail: parsed.error }],
        errors: [parsed.error],
        warnings: [],
        identity: null,
        event: null
      };
    }
    value = parsed.value;
  }
  if (value && typeof value === "object" && value.event) value = value.event;
  return verifyIdentityEvent(value, options);
}
function identityAddressFromDoc(doc, network = "mainnet") {
  return addressFromPublicKey(doc.bchPublicKey, network);
}
function base64FromBytes(bytes) {
  return bytesToBase64(bytes);
}
function publicKeyBytes(hex) {
  return hexToBytes(hex);
}

// src/core/nostr.js
import { finalizeEvent as finalizeEvent2, generateSecretKey, getPublicKey as getPublicKey2, verifyEvent as verifyEvent2 } from "nostr-tools/pure";
import { decode as nip19Decode, npubEncode as npubEncode2, nsecEncode } from "nostr-tools/nip19";
import { SimplePool } from "nostr-tools/pool";
function generateNostrKey() {
  const secretKey = generateSecretKey();
  return nostrKeyFromSecret(secretKey);
}
function nostrKeyFromSecret(secretKey) {
  if (!(secretKey instanceof Uint8Array) || secretKey.length !== 32) {
    throw new Error("Nostr secret key must be 32 bytes");
  }
  const publicKey = getPublicKey2(secretKey);
  return {
    secretKey,
    secretKeyHex: bytesToHex(secretKey),
    nsec: nsecEncode(secretKey),
    publicKey,
    npub: npubEncode2(publicKey)
  };
}
function importNostrSecret(input) {
  const value = String(input || "").trim();
  if (!value) throw new Error("Enter an nsec or 32-byte hex secret key");
  if (value.startsWith("nsec1")) {
    const decoded = nip19Decode(value);
    if (decoded.type !== "nsec" || !(decoded.data instanceof Uint8Array)) {
      throw new Error("Invalid nsec");
    }
    return nostrKeyFromSecret(decoded.data);
  }
  if (isHex(value, 32)) return nostrKeyFromSecret(hexToBytes(value));
  throw new Error("Expected an nsec1\u2026 or 64-character hex secret key");
}
function parseNostrPublicKey(input) {
  const value = String(input || "").trim();
  if (!value) throw new Error("Enter an npub or hex public key");
  if (value.startsWith("npub1")) {
    const decoded = nip19Decode(value);
    if (decoded.type !== "npub") throw new Error("Invalid npub");
    return decoded.data;
  }
  if (isHex(value, 32)) return value.toLowerCase();
  throw new Error("Expected an npub1\u2026 or 64-character hex public key");
}
function normalizeRelays(relays) {
  const out = [];
  for (const relay of relays || []) {
    const valid = validateRelayUrl(relay);
    if (valid && !out.includes(valid)) out.push(valid);
    if (out.length >= LIMITS.relayCount) break;
  }
  return out;
}
async function publishEvent(event, relays, { timeoutMs = 8e3 } = {}) {
  if (!event || typeof event !== "object") throw new Error("No event to publish");
  if (!verifyEvent2(event)) throw new Error("Refusing to publish an event with an invalid signature");
  const targets = normalizeRelays(relays);
  if (targets.length === 0) throw new Error("No valid relay URLs supplied");
  const pool = new SimplePool();
  let promises;
  try {
    promises = pool.publish(targets, event);
  } catch (error) {
    pool.destroy();
    throw error;
  }
  const results = await Promise.all(
    promises.map((promise, index) => withTimeout(promise, timeoutMs, "Relay publish timed out").then((message) => ({ relay: targets[index], ok: true, message: String(message || "accepted") })).catch((error) => ({
      relay: targets[index],
      ok: false,
      message: error instanceof Error ? error.message : String(error)
    })))
  );
  pool.destroy();
  return {
    eventId: event.id,
    accepted: results.filter((result) => result.ok).length,
    total: results.length,
    results
  };
}
async function fetchEvents(relays, filter, { maxWaitMs = 6500 } = {}) {
  const targets = normalizeRelays(relays);
  if (targets.length === 0) return { events: [], relays: [], errors: ["No valid relays"] };
  const pool = new SimplePool();
  let raw = [];
  try {
    raw = await pool.querySync(targets, filter, { maxWait: maxWaitMs });
  } catch (error) {
    pool.destroy();
    return {
      events: [],
      relays: targets,
      errors: [error instanceof Error ? error.message : String(error)]
    };
  }
  const connection = pool.listConnectionStatus();
  pool.destroy();
  const seen = /* @__PURE__ */ new Set();
  const events = [];
  for (const event of raw) {
    if (!event || typeof event.id !== "string" || seen.has(event.id)) continue;
    seen.add(event.id);
    if (!verifyEvent2(event)) continue;
    events.push(event);
  }
  events.sort((a, b) => b.created_at - a.created_at);
  return {
    events,
    relays: targets.map((relay) => ({ relay, connected: Boolean(connection.get(relay)) })),
    errors: []
  };
}
function identifyQuery(raw) {
  let value = String(raw || "").trim();
  if (value.startsWith("nostr:")) value = value.slice("nostr:".length);
  if (!value) return { type: "empty", error: "Enter an npub, CashAddr, event ID or identity ID" };
  if (value.startsWith("npub1")) {
    try {
      return { type: "npub", nostrPublicKey: parseNostrPublicKey(value), input: value };
    } catch (error) {
      return { type: "invalid", error: error.message };
    }
  }
  if (value.startsWith("nsec1")) return { type: "invalid", error: "Never paste a secret key into a lookup field" };
  if (value.startsWith("note1") || value.startsWith("nevent1")) {
    try {
      const decoded = nip19Decode(value);
      const id = decoded.type === "note" ? decoded.data : decoded.data?.id;
      if (isHex(id, 32)) return { type: "event", eventId: id, input: value };
    } catch {
      return { type: "invalid", error: "Invalid note/nevent" };
    }
  }
  if (value.startsWith("bchnostr:v1:")) {
    const id = value.slice("bchnostr:v1:".length);
    if (isHex(id, 32)) return { type: "event", eventId: id, input: value };
  }
  if (isHex(value, 32)) {
    return { type: "hex-or-event", value: value.toLowerCase(), input: value };
  }
  const address = parseCashAddress(value);
  if (!address.error) {
    return { type: "address", address: address.address, network: address.network, input: value };
  }
  return { type: "invalid", error: address.error };
}
async function discoverIdentity(relays, rawQuery, { maxWaitMs = 6500 } = {}) {
  const query = identifyQuery(rawQuery);
  if (query.type === "invalid" || query.type === "empty") {
    return { query, events: [], candidates: [], relays: [], errors: [query.error] };
  }
  const filters = [];
  if (query.type === "npub") {
    filters.push({
      kinds: [IDENTITY_EVENT_KIND],
      authors: [query.nostrPublicKey],
      "#d": [IDENTITY_D_TAG],
      limit: 10
    });
  } else if (query.type === "address") {
    filters.push({
      kinds: [IDENTITY_EVENT_KIND],
      "#b": [query.address],
      "#d": [IDENTITY_D_TAG],
      limit: 20
    });
  } else if (query.type === "event") {
    filters.push({ ids: [query.eventId], limit: 5 });
  } else if (query.type === "hex-or-event") {
    filters.push({
      kinds: [IDENTITY_EVENT_KIND],
      authors: [query.value],
      "#d": [IDENTITY_D_TAG],
      limit: 10
    });
    filters.push({ ids: [query.value], limit: 5 });
  }
  const responses = await Promise.all(
    filters.map((filter) => fetchEvents(relays, filter, { maxWaitMs }))
  );
  const seen = /* @__PURE__ */ new Set();
  const events = [];
  for (const response of responses) {
    for (const event of response.events) {
      if (seen.has(event.id)) continue;
      seen.add(event.id);
      events.push(event);
    }
  }
  const candidates = events.filter((event) => event.kind === IDENTITY_EVENT_KIND && getTagValue(event, "d") === IDENTITY_D_TAG).map((event) => ({ event, result: verifyIdentityEvent(event) })).sort((a, b) => Number(b.result.ok) - Number(a.result.ok) || b.event.created_at - a.event.created_at);
  return {
    query,
    events,
    candidates,
    relays: responses[0]?.relays || [],
    errors: responses.flatMap((response) => response.errors)
  };
}
async function fetchIdentityByNpub(relays, npub) {
  return discoverIdentity(relays, npub);
}
async function fetchIdentityByAddress(relays, address) {
  return discoverIdentity(relays, address);
}
async function fetchAttestations(relays, subjectPublicKey, { maxWaitMs = 6500 } = {}) {
  const filter = {
    kinds: [IDENTITY_EVENT_KIND],
    "#p": [subjectPublicKey],
    "#t": [ATTESTATION_TAG],
    limit: 100
  };
  const response = await fetchEvents(relays, filter, { maxWaitMs });
  return {
    ...response,
    events: response.events.filter((event) => getTagValue(event, "t") === ATTESTATION_TAG)
  };
}
function signNostrEvent(template, secretKey) {
  return finalizeEvent2(template, secretKey);
}
function describeEvent(event) {
  return `${event.kind}:${short(event.id, 8, 6)} by ${short(event.pubkey, 8, 6)}`;
}

// src/core/auth.js
import { finalizeEvent as finalizeEvent3, getEventHash as getEventHash2, verifyEvent as verifyEvent3 } from "nostr-tools/pure";
var AUTH_TITLE = "BCH-Nostr Authentication";
function validateDomain(domain) {
  const value = String(domain || "").trim().toLowerCase();
  if (!value || value.length > 253) return null;
  if (!/^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::[0-9]{1,5})?$/.test(value)) return null;
  return value;
}
function createAuthChallenge({ domain = "demo.bch-identity.local", ttlSeconds = 300, now = nowSeconds() } = {}) {
  const cleanDomain = validateDomain(domain);
  if (!cleanDomain) throw new Error("Invalid application domain");
  const challenge = {
    type: CHALLENGE_TYPE,
    version: PROTOCOL_VERSION,
    challenge: randomHex(LIMITS.challengeBytes),
    domain: cleanDomain,
    createdAt: isoFromSeconds(now),
    expiresAt: isoFromSeconds(now + ttlSeconds)
  };
  return challenge;
}
function parseChallenge(input) {
  let value = input;
  if (typeof input === "string") {
    const parsed = safeJsonParse(input);
    if (parsed.error) return { ok: false, error: `Challenge is not valid JSON: ${parsed.error}` };
    value = parsed.value;
  }
  if (!value || typeof value !== "object") return { ok: false, error: "No challenge object" };
  if (value.type !== CHALLENGE_TYPE || value.version !== PROTOCOL_VERSION) {
    return { ok: false, error: "Not a supported bch-nostr auth challenge" };
  }
  if (!isHex(value.challenge, LIMITS.challengeBytes)) {
    return { ok: false, error: "Challenge must be 32-byte hex" };
  }
  if (!validateDomain(value.domain)) return { ok: false, error: "Challenge domain is invalid" };
  const createdAt = secondsFromIso(value.createdAt);
  const expiresAt = secondsFromIso(value.expiresAt);
  if (createdAt === null || expiresAt === null || expiresAt <= createdAt) {
    return { ok: false, error: "Challenge timestamps are invalid" };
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
      expiresAtSeconds: expiresAt
    }
  };
}
function buildAuthMessage({
  domain,
  challenge,
  identityEventId,
  bchAddress,
  bchPublicKey,
  nostrPublicKey,
  createdAt
}) {
  const createdAtIso = typeof createdAt === "number" ? isoFromSeconds(createdAt) : createdAt;
  return [
    AUTH_TITLE,
    `version: ${PROTOCOL_VERSION}`,
    `domain: ${domain}`,
    `challenge: ${challenge}`,
    `identity_event: ${identityEventId}`,
    `bch_address: ${bchAddress}`,
    `bch_public_key: ${bchPublicKey.toLowerCase()}`,
    `nostr_public_key: ${nostrPublicKey.toLowerCase()}`,
    `created_at: ${createdAtIso}`
  ].join("\n");
}
function parseAuthMessage(message) {
  if (typeof message !== "string" || message.length > 4096) {
    return { ok: false, error: "Auth message is missing or too large" };
  }
  const lines = message.split("\n");
  if (lines.length !== 9 || lines[0] !== AUTH_TITLE) {
    return { ok: false, error: "Unexpected auth message structure" };
  }
  const names = ["version", "domain", "challenge", "identity_event", "bch_address", "bch_public_key", "nostr_public_key", "created_at"];
  const fields = {};
  for (let i = 0; i < names.length; i += 1) {
    const prefix = `${names[i]}: `;
    if (!lines[i + 1].startsWith(prefix)) return { ok: false, error: `Missing ${names[i]}` };
    fields[names[i]] = lines[i + 1].slice(prefix.length);
  }
  const createdAtSeconds = secondsFromIso(fields.created_at);
  if (createdAtSeconds === null) return { ok: false, error: "Invalid created_at" };
  return { ok: true, fields: { ...fields, createdAtSeconds } };
}
function createAuthResponse({ identityEvent, bchKey, nostrKey, challenge: challengeInput }) {
  const parsedChallenge = parseChallenge(challengeInput);
  if (!parsedChallenge.ok) throw new Error(parsedChallenge.error);
  const challenge = parsedChallenge.challenge;
  const identityCheck = verifyIdentityEvent(identityEvent);
  if (!identityCheck.ok) {
    throw new Error(`Identity event is not valid: ${identityCheck.errors.join("; ") || "verification failed"}`);
  }
  const parsedDoc = parseIdentityDocument(identityEvent);
  if (!parsedDoc.ok) throw new Error(parsedDoc.error);
  const doc = parsedDoc.doc;
  if (bchKey.publicKeyHex !== doc.bchPublicKey) {
    throw new Error("BCH key does not match the identity event");
  }
  if (nostrKey.publicKey !== doc.nostrPublicKey) {
    throw new Error("Nostr key does not match the identity event");
  }
  const createdAt = nowSeconds();
  const authMessage = buildAuthMessage({
    domain: challenge.domain,
    challenge: challenge.challenge,
    identityEventId: identityEvent.id,
    bchAddress: doc.bchAddress,
    bchPublicKey: doc.bchPublicKey,
    nostrPublicKey: doc.nostrPublicKey,
    createdAt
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
    bchSignatureAlgorithm: "ecdsa-secp256k1-der-base64",
    bchMessagePrefix: "bitcoin-signed-message",
    createdAt,
    authMessage
  };
  const event = finalizeEvent3(
    {
      kind: AUTH_EVENT_KIND,
      created_at: createdAt,
      tags: [
        ["challenge", challenge.challenge],
        ["domain", challenge.domain],
        ["b", doc.bchAddress],
        ["p", doc.nostrPublicKey],
        ["client", "bch-nostr-identity-poc"]
      ],
      content: JSON.stringify(auth)
    },
    nostrKey.secretKey
  );
  return { event, auth, challenge };
}
function verifyAuthResponse({
  response,
  identityResult,
  challenge: challengeInput,
  usedChallenges = [],
  now = nowSeconds()
}) {
  const checks = [];
  const errors = [];
  const add = (id, label, ok2, detail) => checks.push({ id, label, ok: Boolean(ok2), detail: detail || "" });
  const fail = (id, label, detail) => {
    add(id, label, false, detail);
    errors.push(`${label}: ${detail}`);
  };
  if (!identityResult || !identityResult.ok || !identityResult.identity) {
    fail("identity", "BCH-Nostr identity is verified", "Verify the identity event before authenticating");
  } else {
    add("identity", "BCH-Nostr identity is verified", true, short(identityResult.event.id));
  }
  const identity = identityResult?.identity;
  const challengeParsed = parseChallenge(challengeInput);
  if (!challengeParsed.ok) {
    fail("challenge_format", "Challenge is well-formed", challengeParsed.error);
    return { ok: false, checks, errors, session: null };
  }
  const challenge = challengeParsed.challenge;
  add("challenge_format", "Challenge is well-formed", true, `${challenge.domain} / ${short(challenge.challenge, 8, 6)}`);
  if (challenge.expiresAtSeconds <= now) {
    fail("challenge_expiry", "Challenge has not expired", `Expired at ${challenge.expiresAt}`);
  } else {
    add("challenge_expiry", "Challenge has not expired", true, challenge.expiresAt);
  }
  const used = usedChallenges instanceof Set ? usedChallenges : new Set(usedChallenges || []);
  if (used.has(challenge.challenge)) {
    fail("challenge_reuse", "Challenge has not been used before", "Replay detected");
  } else {
    add("challenge_reuse", "Challenge has not been used before", true, "Unused nonce");
  }
  let value = response;
  if (value && typeof value === "object" && value.event) value = value.event;
  if (typeof value === "string") {
    const parsed = safeJsonParse(value);
    if (parsed.error) {
      fail("response_json", "Auth response is valid JSON", parsed.error);
      return { ok: false, checks, errors, session: null };
    }
    value = parsed.value?.event || parsed.value;
  }
  if (!value || typeof value !== "object") {
    fail("response_json", "Auth response is valid JSON", "No event supplied");
    return { ok: false, checks, errors, session: null };
  }
  const event = value;
  if (event.kind !== AUTH_EVENT_KIND) {
    fail("auth_kind", "NIP-42 authentication event (kind 22242)", `Got kind ${event.kind}`);
  } else {
    add("auth_kind", "NIP-42 authentication event (kind 22242)", true, "kind 22242");
  }
  let idOk = false;
  try {
    idOk = getEventHash2({
      kind: event.kind,
      pubkey: event.pubkey,
      created_at: event.created_at,
      tags: event.tags,
      content: event.content
    }) === event.id;
  } catch {
    idOk = false;
  }
  add("auth_event_id", "Auth event ID matches its content", idOk, idOk ? short(event.id) : "ID mismatch");
  let sigOk = false;
  try {
    sigOk = idOk && verifyEvent3(event);
  } catch {
    sigOk = false;
  }
  add(
    "auth_nostr_signature",
    "Auth event Nostr signature verifies",
    sigOk,
    sigOk ? "BIP-340 valid" : "Bad signature"
  );
  if (!sigOk) return { ok: false, checks, errors, session: null };
  const tagChallenge = event.tags?.find((tag) => tag[0] === "challenge")?.[1];
  const tagDomain = event.tags?.find((tag) => tag[0] === "domain")?.[1];
  const tagBch = event.tags?.find((tag) => tag[0] === "b")?.[1];
  add(
    "auth_tag_challenge",
    "Challenge tag matches",
    tagChallenge === challenge.challenge,
    tagChallenge === challenge.challenge ? short(tagChallenge) : "Mismatch"
  );
  add(
    "auth_tag_domain",
    "Domain tag matches",
    tagDomain === challenge.domain,
    `${tagDomain || "missing"} / ${challenge.domain}`
  );
  if (identity) {
    add(
      "auth_pubkey",
      "Auth event signer is the identity Nostr key",
      event.pubkey === identity.nostrPublicKey,
      short(event.pubkey)
    );
    add(
      "auth_bch_tag",
      "BCH tag matches the identity",
      tagBch === identity.bchAddress,
      `${tagBch || "missing"}`
    );
  }
  const parsedContent = safeJsonParse(event.content || "");
  if (parsedContent.error) {
    fail("auth_content", "Auth content is JSON", parsedContent.error);
    return { ok: false, checks, errors, session: null };
  }
  const auth = parsedContent.value;
  const contentOk = auth && auth.type === AUTH_TYPE && auth.version === PROTOCOL_VERSION && auth.identityEventId === identity?.eventId && auth.domain === challenge.domain && auth.challenge === challenge.challenge && auth.bchAddress === identity?.bchAddress && auth.bchPublicKey === identity?.bchPublicKey && auth.createdAt === event.created_at && typeof auth.authMessage === "string";
  add(
    "auth_content",
    "Auth content is bound to this identity and challenge",
    contentOk,
    contentOk ? "All fields match" : "Content mismatch"
  );
  if (!contentOk) errors.push("Authentication response content does not match the request.");
  if (identity && event.pubkey !== identity.nostrPublicKey) {
    errors.push("Auth event was signed by a different Nostr key than the identity.");
  }
  const eventAge = Math.abs(now - event.created_at);
  const fresh = Number.isInteger(event.created_at) && event.created_at <= now + LIMITS.clockSkewSeconds && eventAge <= LIMITS.authWindowSeconds;
  add(
    "auth_freshness",
    "Auth event is within the freshness window",
    fresh,
    fresh ? `${isoFromSeconds(event.created_at)}` : "Too old or in the future"
  );
  if (!fresh) errors.push("Authentication response is outside the allowed time window.");
  if (identity) {
    const rebuilt = buildAuthMessage({
      domain: challenge.domain,
      challenge: challenge.challenge,
      identityEventId: identity.eventId,
      bchAddress: identity.bchAddress,
      bchPublicKey: identity.bchPublicKey,
      nostrPublicKey: identity.nostrPublicKey,
      createdAt: event.created_at
    });
    add(
      "auth_message",
      "Auth message is canonical and matches",
      rebuilt === auth?.authMessage,
      rebuilt === auth?.authMessage ? "Exact match" : "Message mismatch"
    );
    const bch = verifyBchMessage({
      message: rebuilt,
      signatureBase64: auth?.bchSignature,
      publicKey: identity.bchPublicKey,
      address: identity.bchAddress,
      network: identity.network
    });
    add(
      "auth_bch_signature",
      "Live BCH signature over the challenge",
      bch.ok,
      bch.ok ? `digest ${short(bch.digestHex, 12, 8)}` : bch.error
    );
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
      displayName: identity.displayName
    } : null
  };
}

// src/core/attestation.js
import { finalizeEvent as finalizeEvent4, getEventHash as getEventHash3, verifyEvent as verifyEvent4 } from "nostr-tools/pure";
import { npubEncode as npubEncode3 } from "nostr-tools/nip19";
var ATTESTATION_TITLE = "BCH-Nostr Attestation";
function validateSchema(schema) {
  const value = String(schema || "").trim().toLowerCase();
  if (!/^[a-z0-9][a-z0-9._-]{0,63}$/.test(value)) return null;
  return value;
}
function buildAttestationMessage({
  issuerIdentityId,
  issuerBchAddress,
  issuerBchPublicKey,
  issuerNostrPublicKey,
  subjectBchAddress,
  subjectNostrPublicKey,
  schema,
  claim,
  createdAt
}) {
  const createdAtIso = typeof createdAt === "number" ? isoFromSeconds(createdAt) : createdAt;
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
    `created_at: ${createdAtIso}`
  ].join("\n");
}
function parseAttestationMessage(message) {
  if (typeof message !== "string" || message.length > 8192) {
    return { ok: false, error: "Attestation message is missing or too large" };
  }
  const lines = message.split("\n");
  if (lines.length !== 11 || lines[0] !== ATTESTATION_TITLE) {
    return { ok: false, error: "Unexpected attestation message structure" };
  }
  const names = [
    "version",
    "issuer_identity",
    "issuer_bch_address",
    "issuer_bch_public_key",
    "issuer_nostr_public_key",
    "subject_bch_address",
    "subject_nostr_public_key",
    "schema",
    "claim",
    "created_at"
  ];
  const fields = {};
  for (let i = 0; i < names.length; i += 1) {
    const prefix = `${names[i]}: `;
    if (!lines[i + 1].startsWith(prefix)) return { ok: false, error: `Missing ${names[i]}` };
    fields[names[i]] = lines[i + 1].slice(prefix.length);
  }
  const createdAt = secondsFromIso(fields.created_at);
  if (createdAt === null) return { ok: false, error: "Invalid created_at" };
  return { ok: true, fields: { ...fields, createdAt } };
}
function createAttestation({
  issuerIdentityEvent,
  issuerBchKey,
  issuerNostrKey,
  subjectNostrPublicKey,
  subjectBchAddress,
  schema = "vouch",
  claim,
  createdAt = nowSeconds()
}) {
  const issuerCheck = verifyIdentityEvent(issuerIdentityEvent);
  if (!issuerCheck.ok) {
    throw new Error(`Issuer identity is not valid: ${issuerCheck.errors.join("; ") || "verification failed"}`);
  }
  const docResult = parseIdentityDocument(issuerIdentityEvent);
  if (!docResult.ok) throw new Error(docResult.error);
  const doc = docResult.doc;
  if (issuerNostrKey.publicKey !== doc.nostrPublicKey) throw new Error("Issuer Nostr key mismatch");
  if (issuerBchKey.publicKeyHex !== doc.bchPublicKey) throw new Error("Issuer BCH key mismatch");
  if (!isHex(subjectNostrPublicKey, 32)) throw new Error("Subject Nostr public key must be 32-byte hex");
  const subjectAddress = parseCashAddress(subjectBchAddress);
  if (subjectAddress.error) throw new Error(subjectAddress.error);
  const cleanSchema = validateSchema(schema);
  if (!cleanSchema) throw new Error("Invalid attestation schema");
  const cleanClaim = cleanText(claim, LIMITS.attestationClaim);
  if (!cleanClaim) throw new Error("Attestation claim is empty");
  const message = buildAttestationMessage({
    issuerIdentityId: issuerIdentityEvent.id,
    issuerBchAddress: doc.bchAddress,
    issuerBchPublicKey: doc.bchPublicKey,
    issuerNostrPublicKey: doc.nostrPublicKey,
    subjectBchAddress: subjectAddress.address,
    subjectNostrPublicKey,
    schema: cleanSchema,
    claim: cleanClaim,
    createdAt
  });
  const signed = signBchMessage(message, issuerBchKey.privateKey);
  const attestation = {
    type: ATTESTATION_TYPE,
    version: PROTOCOL_VERSION,
    issuer: {
      identityEventId: issuerIdentityEvent.id,
      nostrPublicKey: doc.nostrPublicKey,
      bchAddress: doc.bchAddress,
      bchPublicKey: doc.bchPublicKey
    },
    subject: {
      nostrPublicKey: subjectNostrPublicKey,
      bchAddress: subjectAddress.address
    },
    schema: cleanSchema,
    claim: cleanClaim,
    createdAt,
    bchSignature: signed.signature,
    bchSignatureAlgorithm: "ecdsa-secp256k1-der-base64",
    bchMessagePrefix: "bitcoin-signed-message",
    attestationMessage: message
  };
  const event = finalizeEvent4(
    {
      kind: ATTESTATION_EVENT_KIND,
      created_at: createdAt,
      tags: [
        ["d", `attestation:${npubEncode3(subjectNostrPublicKey)}:${cleanSchema}`],
        ["p", subjectNostrPublicKey],
        ["b", subjectAddress.address],
        ["schema", cleanSchema],
        ["t", ATTESTATION_TAG],
        ["client", "bch-nostr-identity-poc"]
      ],
      content: JSON.stringify(attestation)
    },
    issuerNostrKey.secretKey
  );
  return { event, attestation };
}
function verifyAttestation({ event, issuerIdentityResult, expectedSubject } = {}) {
  const checks = [];
  const errors = [];
  const add = (id, label, ok2, detail) => checks.push({ id, label, ok: Boolean(ok2), detail: detail || "" });
  const fail = (id, label, detail) => {
    add(id, label, false, detail);
    errors.push(`${label}: ${detail}`);
  };
  if (!event || typeof event !== "object") {
    fail("event", "Attestation event is an object", "No event");
    return { ok: false, checks, errors, attestation: null };
  }
  add(
    "event_kind",
    "Attestation is a kind-30078 event",
    event.kind === ATTESTATION_EVENT_KIND,
    `kind ${event.kind}`
  );
  add(
    "tag",
    "Attestation t-tag is present",
    getTagValue(event, "t") === ATTESTATION_TAG,
    getTagValue(event, "t") || "missing"
  );
  let idOk = false;
  try {
    idOk = getEventHash3({
      kind: event.kind,
      pubkey: event.pubkey,
      created_at: event.created_at,
      tags: event.tags,
      content: event.content
    }) === event.id;
  } catch {
    idOk = false;
  }
  add("event_id", "Attestation event ID matches content", idOk, idOk ? short(event.id) : "ID mismatch");
  let sigOk = false;
  try {
    sigOk = idOk && verifyEvent4(event);
  } catch {
    sigOk = false;
  }
  add("nostr_signature", "Issuer Nostr signature verifies", sigOk, sigOk ? "BIP-340 valid" : "Bad signature");
  if (!sigOk) return { ok: false, checks, errors, attestation: null };
  const parsed = safeJsonParse(event.content || "");
  if (parsed.error) {
    fail("content", "Attestation content is JSON", parsed.error);
    return { ok: false, checks, errors, attestation: null };
  }
  const attestation = parsed.value;
  const shapeOk = attestation?.type === ATTESTATION_TYPE && attestation?.version === PROTOCOL_VERSION && attestation?.issuer && attestation?.subject && typeof attestation.claim === "string" && typeof attestation.schema === "string" && isHex(attestation.issuer.nostrPublicKey, 32) && isHex(attestation.subject.nostrPublicKey, 32) && isHex(attestation.issuer.bchPublicKey, 33) && typeof attestation.attestationMessage === "string";
  add(
    "content",
    "Attestation content has required fields",
    shapeOk,
    shapeOk ? `${attestation.schema}: ${short(attestation.claim, 30, 10)}` : "Malformed content"
  );
  if (!shapeOk) {
    return { ok: false, checks, errors, attestation: null };
  }
  add(
    "issuer_signer",
    "Attestation signer is the issuer Nostr key",
    event.pubkey === attestation.issuer.nostrPublicKey,
    short(event.pubkey)
  );
  add(
    "subject_tags",
    "Subject p/bch tags match content",
    getTagValue(event, "p") === attestation.subject.nostrPublicKey && getTagValue(event, "b") === attestation.subject.bchAddress,
    `${short(attestation.subject.nostrPublicKey)} / ${short(attestation.subject.bchAddress, 14, 8)}`
  );
  add(
    "schema_tag",
    "schema tag matches content",
    getTagValue(event, "schema") === attestation.schema,
    attestation.schema
  );
  add(
    "timestamp",
    "createdAt matches event.created_at",
    attestation.createdAt === event.created_at,
    isoFromSeconds(event.created_at)
  );
  if (expectedSubject) {
    const expectedNpub = typeof expectedSubject === "string" ? expectedSubject : expectedSubject.nostrPublicKey;
    const expectedAddress = typeof expectedSubject === "object" ? expectedSubject.bchAddress : void 0;
    add(
      "expected_subject",
      "Attestation subject is the expected identity",
      attestation.subject.nostrPublicKey === expectedNpub && (!expectedAddress || attestation.subject.bchAddress === expectedAddress),
      short(attestation.subject.nostrPublicKey)
    );
  }
  if (!issuerIdentityResult?.ok) {
    fail(
      "issuer_identity",
      "Issuer has a verified BCH-Nostr identity",
      "Fetch and verify the issuer identity event to complete verification"
    );
  } else {
    const issuer = issuerIdentityResult.identity;
    const issuerMatch = attestation.issuer.identityEventId === issuer.eventId && attestation.issuer.nostrPublicKey === issuer.nostrPublicKey && attestation.issuer.bchAddress === issuer.bchAddress && attestation.issuer.bchPublicKey === issuer.bchPublicKey;
    add(
      "issuer_identity",
      "Issuer identity event matches attestation",
      issuerMatch,
      issuerMatch ? short(issuer.eventId) : "Issuer fields do not match"
    );
    if (!issuerMatch) errors.push("Attestation issuer does not match the supplied identity event.");
    const rebuilt = buildAttestationMessage({
      issuerIdentityId: attestation.issuer.identityEventId,
      issuerBchAddress: attestation.issuer.bchAddress,
      issuerBchPublicKey: attestation.issuer.bchPublicKey,
      issuerNostrPublicKey: attestation.issuer.nostrPublicKey,
      subjectBchAddress: attestation.subject.bchAddress,
      subjectNostrPublicKey: attestation.subject.nostrPublicKey,
      schema: attestation.schema,
      claim: attestation.claim,
      createdAt: attestation.createdAt
    });
    add(
      "attestation_message",
      "Attestation message matches canonical form",
      rebuilt === attestation.attestationMessage,
      rebuilt === attestation.attestationMessage ? "Exact match" : "Message mismatch"
    );
    const bch = verifyBchMessage({
      message: rebuilt,
      signatureBase64: attestation.bchSignature,
      publicKey: issuer.bchPublicKey,
      address: issuer.bchAddress,
      network: issuer.network
    });
    add(
      "issuer_bch_signature",
      "Issuer BCH signature verifies",
      bch.ok,
      bch.ok ? `digest ${short(bch.digestHex, 12, 8)}` : bch.error
    );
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
      issuerNpub: npubEncode3(attestation.issuer.nostrPublicKey),
      issuerBchAddress: attestation.issuer.bchAddress,
      subjectNpub: npubEncode3(attestation.subject.nostrPublicKey),
      subjectBchAddress: attestation.subject.bchAddress,
      createdAt: event.created_at,
      createdAtIso: isoFromSeconds(event.created_at)
    } : null
  };
}
function attestationDeeplink(event) {
  return `nostr:${event.id}`;
}
function validateAttestationRelay(relay) {
  return validateRelayUrl(relay);
}

// src/core/payment.js
function bchToSats(amountBch) {
  const value = String(amountBch ?? "").trim();
  if (!/^(?:0|[1-9][0-9]*)(?:\.[0-9]{1,8})?$/.test(value)) {
    throw new Error("Amount must be a positive BCH decimal with at most 8 places");
  }
  const [whole, fraction = ""] = value.split(".");
  const sats = BigInt(whole) * 100000000n + BigInt(fraction.padEnd(8, "0"));
  if (sats <= 0n) throw new Error("Amount must be greater than zero");
  if (sats > 2100000000000000n) throw new Error("Amount exceeds the BCH supply");
  return Number(sats);
}
function satsToBch(sats) {
  const value = BigInt(sats);
  if (value < 0n) throw new Error("Sats cannot be negative");
  const whole = value / 100000000n;
  const fraction = value % 100000000n;
  return fraction === 0n ? whole.toString() : `${whole}.${fraction.toString().padStart(8, "0").replace(/0+$/, "")}`;
}
function buildPaymentUri({ address, amountBch, label, message } = {}) {
  const parsed = parseCashAddress(address);
  if (parsed.error) throw new Error(parsed.error);
  const params = [];
  let amountSats = null;
  if (amountBch !== void 0 && amountBch !== null && String(amountBch).trim() !== "") {
    amountSats = bchToSats(amountBch);
    params.push(`amount=${satsToBch(amountSats)}`);
  }
  if (label) params.push(`label=${encodeURIComponent(String(label).slice(0, 100))}`);
  if (message) params.push(`message=${encodeURIComponent(String(message).slice(0, 280))}`);
  const uri = `bitcoincash:${parsed.address.replace(/^bitcoincash:/, "")}${params.length ? `?${params.join("&")}` : ""}`;
  return {
    uri,
    address: parsed.address,
    network: parsed.network,
    amountSats,
    amountBch: amountSats === null ? null : satsToBch(amountSats)
  };
}
function parsePaymentUri(uri) {
  const value = String(uri || "").trim();
  if (!value.toLowerCase().startsWith("bitcoincash:")) {
    throw new Error("Only bitcoincash: BIP21 URIs are supported");
  }
  const [addressPart, queryPart] = value.slice("bitcoincash:".length).split("?");
  const parsed = parseCashAddress(addressPart);
  if (parsed.error) throw new Error(parsed.error);
  const params = new URLSearchParams(queryPart || "");
  return {
    address: parsed.address,
    network: parsed.network,
    amountBch: params.get("amount"),
    label: params.get("label"),
    message: params.get("message")
  };
}
export {
  ATTESTATION_EVENT_KIND,
  ATTESTATION_TAG,
  ATTESTATION_TITLE,
  ATTESTATION_TYPE,
  AUTH_EVENT_KIND,
  AUTH_TITLE,
  AUTH_TYPE,
  BCH_MESSAGE_MAGIC,
  BCH_MESSAGE_PREFIX_ID,
  BCH_SIGNATURE_ALGORITHM,
  BINDING_TITLE,
  CHALLENGE_TYPE,
  DEFAULT_RELAYS,
  IDENTITY_D_TAG,
  IDENTITY_EVENT_KIND,
  IDENTITY_TAG,
  IDENTITY_TYPE,
  KIND_LABELS,
  LIMITS,
  LOCAL_RELAY,
  NETWORKS,
  PROTOCOL_NAME,
  PROTOCOL_VERSION,
  addressFromPublicKey,
  attestationDeeplink,
  base64FromBytes,
  base64ToBytes,
  bchAddressFromPrivateKey,
  bchKeyFromPrivate,
  bchToSats,
  bitcoinMessageHash,
  buildAttestationMessage,
  buildAuthMessage,
  buildBindingMessage,
  buildPaymentUri,
  bytesToBase64,
  bytesToHex,
  clamp,
  cleanText,
  createAttestation,
  createAuthChallenge,
  createAuthResponse,
  createIdentity,
  describeEvent,
  discoverIdentity,
  fetchAttestations,
  fetchEvents,
  fetchIdentityByAddress,
  fetchIdentityByNpub,
  generateBchKey,
  generateNostrKey,
  getTagValue,
  getTagValues,
  hexToBytes,
  identifyQuery,
  identityAddressFromDoc,
  importBchWif,
  importNostrSecret,
  isHex,
  isoFromSeconds,
  networkConfig,
  normalizeRelayList,
  normalizeRelays,
  nostrKeyFromSecret,
  nostrPublicKeyFromSecret,
  nowSeconds,
  parseAttestationMessage,
  parseAuthMessage,
  parseBindingMessage,
  parseCashAddress,
  parseChallenge,
  parseIdentityDocument,
  parseNostrPublicKey,
  parsePaymentUri,
  publicKeyBytes,
  publishEvent,
  randomHex,
  safeJsonParse,
  sameUnderlyingKey,
  satsToBch,
  secondsFromIso,
  short,
  signBchMessage,
  signNostrEvent,
  stableJson,
  unixNowIso,
  utf8,
  validateAttestationRelay,
  validateBchPrivateKey,
  validateDomain,
  validateNostrSecretKey,
  validateRelayUrl,
  validateSchema,
  verifyAttestation,
  verifyAuthResponse,
  verifyBchMessage,
  verifyIdentityEvent,
  verifyIdentityJson,
  withTimeout
};
