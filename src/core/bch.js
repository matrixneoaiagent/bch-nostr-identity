/**
 * Bitcoin Cash key, address and signed-message helpers.
 *
 * Message signing uses the long-standing "Bitcoin Signed Message" digest:
 *
 *   hash256( 0x18 || "Bitcoin Signed Message:\n" || varint(len(msg)) || msg )
 *
 * The signature is a low-S ECDSA secp256k1 signature in DER form, base64
 * encoded. This is the format produced/consumed by BCH wallets such as
 * Electron Cash, and it is verifiable from the BCH public key alone. The
 * public key is included in the identity document, and the claimed P2PKH
 * CashAddr is re-derived from that key during verification.
 */
import {
  decodeCashAddress,
  decodePrivateKeyWif,
  encodeCashAddress,
  encodePrivateKeyWif,
  hash256,
  privateKeyToP2pkhCashAddress,
  publicKeyToP2pkhCashAddress,
  secp256k1 as secp256k1Promise,
} from '@bitauth/libauth';
import {
  BCH_MESSAGE_MAGIC,
  NETWORKS,
} from './constants.js';
import {
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  hexToBytes,
  isHex,
  utf8,
} from './util.js';

const secp = await secp256k1Promise;

const ADDRESS_NETWORKS = {
  bitcoincash: 'mainnet',
  bchtest: 'testnet',
};

const CRC_VARINT = (value) => {
  if (value < 0xfd) return Uint8Array.of(value);
  if (value <= 0xffff) {
    return Uint8Array.of(0xfd, value & 0xff, (value >> 8) & 0xff);
  }
  return Uint8Array.of(
    0xfe,
    value & 0xff,
    (value >> 8) & 0xff,
    (value >> 16) & 0xff,
    (value >> 24) & 0xff,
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

/** Standard BCH/Bitcoin signed-message digest (double SHA-256). */
export function bitcoinMessageHash(message) {
  const body = typeof message === 'string' ? utf8(message) : message;
  return hash256(
    concatBytes(
      Uint8Array.of(0x18),
      utf8(BCH_MESSAGE_MAGIC),
      CRC_VARINT(body.length),
      body,
    ),
  );
}

export function networkConfig(network = 'mainnet') {
  const config = NETWORKS[network];
  if (!config) throw new Error(`Unsupported BCH network: ${network}`);
  return config;
}

export function validateBchPrivateKey(privateKey) {
  if (!(privateKey instanceof Uint8Array) || privateKey.length !== 32) return false;
  return secp.validatePrivateKey(privateKey);
}

/** Create a fresh BCH private key from the platform CSPRNG. */
export function generateBchKey(network = 'mainnet') {
  for (let attempt = 0; attempt < 32; attempt += 1) {
    const privateKey = new Uint8Array(32);
    globalThis.crypto.getRandomValues(privateKey);
    if (validateBchPrivateKey(privateKey)) {
      return bchKeyFromPrivate(privateKey, network);
    }
  }
  throw new Error('Unable to generate a valid BCH private key');
}

export function bchKeyFromPrivate(privateKey, network = 'mainnet') {
  if (!validateBchPrivateKey(privateKey)) throw new Error('Invalid BCH private key');
  const config = networkConfig(network);
  const publicKey = secp.derivePublicKeyCompressed(privateKey);
  if (typeof publicKey === 'string') throw new Error(publicKey);
  const addressResult = publicKeyToP2pkhCashAddress({
    publicKey,
    prefix: config.cashAddressPrefix,
  });
  if (typeof addressResult === 'string') throw new Error(addressResult);
  return {
    network,
    privateKey,
    privateKeyHex: bytesToHex(privateKey),
    wif: encodePrivateKeyWif(privateKey, config.wifType),
    publicKey,
    publicKeyHex: bytesToHex(publicKey),
    address: addressResult.address,
  };
}

export function importBchWif(wif, network = 'mainnet') {
  const decoded = decodePrivateKeyWif(String(wif || '').trim());
  if (typeof decoded === 'string') throw new Error(`Invalid WIF: ${decoded}`);
  const expected = networkConfig(network).wifType;
  if (decoded.type !== expected) {
    throw new Error(`WIF is ${decoded.type}; expected ${expected} for ${network}`);
  }
  return bchKeyFromPrivate(decoded.privateKey, network);
}

/** Validate a CashAddr, optionally enforcing a network. Returns canonical form. */
export function parseCashAddress(address, expectedNetwork) {
  if (typeof address !== 'string') return { error: 'Address must be a string' };
  const trimmed = address.trim();
  if (!trimmed || trimmed.length > 128) return { error: 'Invalid address length' };
  const full = trimmed.includes(':')
    ? trimmed
    : `bitcoincash:${trimmed}`;
  let decoded;
  try {
    decoded = decodeCashAddress(full);
  } catch (error) {
    return { error: error instanceof Error ? error.message : String(error) };
  }
  if (typeof decoded === 'string' || !decoded) {
    return { error: `Invalid CashAddr: ${decoded || 'unknown error'}` };
  }
  const network = ADDRESS_NETWORKS[decoded.prefix];
  if (!network) return { error: `Unsupported address prefix: ${decoded.prefix}` };
  if (expectedNetwork && network !== expectedNetwork) {
    return { error: `Address is ${network}, expected ${expectedNetwork}` };
  }
  if (decoded.type !== 'p2pkh') {
    return { error: `Only P2PKH addresses are supported in this PoC (got ${decoded.type})` };
  }
  const canonical = encodeCashAddress({
    prefix: decoded.prefix,
    payload: decoded.payload,
    type: decoded.type,
  });
  if (typeof canonical === 'string') return { error: canonical };
  return {
    address: canonical.address,
    network,
    prefix: decoded.prefix,
    payloadHex: bytesToHex(decoded.payload),
    type: decoded.type,
  };
}

export function addressFromPublicKey(publicKey, network = 'mainnet') {
  const key = typeof publicKey === 'string' ? hexToBytes(publicKey) : publicKey;
  if (!(key instanceof Uint8Array) || key.length !== 33 || ![2, 3].includes(key[0])) {
    throw new Error('A compressed 33-byte secp256k1 public key is required');
  }
  if (!secp.validatePublicKey(key)) throw new Error('Invalid BCH public key');
  const address = publicKeyToP2pkhCashAddress({
    publicKey: key,
    prefix: networkConfig(network).cashAddressPrefix,
  });
  if (typeof address === 'string') throw new Error(address);
  return address.address;
}

export function bchAddressFromPrivateKey(privateKey, network = 'mainnet') {
  const prefix = networkConfig(network).cashAddressPrefix;
  const address = privateKeyToP2pkhCashAddress({ privateKey, prefix });
  if (typeof address === 'string') throw new Error(address);
  return address.address;
}

/** Sign a UTF-8 message using the BCH key. Returns base64 DER + digest hex. */
export function signBchMessage(message, privateKey) {
  if (!validateBchPrivateKey(privateKey)) throw new Error('Invalid BCH private key');
  const digest = bitcoinMessageHash(message);
  const signature = secp.signMessageHashDER(privateKey, digest);
  if (typeof signature === 'string') throw new Error(signature);
  if (!secp.verifySignatureDER(signature, secp.derivePublicKeyCompressed(privateKey), digest)) {
    throw new Error('BCH signature self-check failed');
  }
  return {
    signature: bytesToBase64(signature),
    signatureHex: bytesToHex(signature),
    digestHex: bytesToHex(digest),
    digest,
  };
}

/**
 * Verify a BCH signed message against a public key and re-derived address.
 * Does not throw for bad input; returns a structured result.
 */
export function verifyBchMessage({
  message,
  signatureBase64,
  publicKey,
  address,
  network = 'mainnet',
}) {
  try {
    const key = typeof publicKey === 'string' ? hexToBytes(publicKey) : publicKey;
    if (!(key instanceof Uint8Array) || key.length !== 33 || ![2, 3].includes(key[0])) {
      return { ok: false, error: 'Public key must be compressed (33 bytes)' };
    }
    if (!secp.validatePublicKey(key)) return { ok: false, error: 'Invalid BCH public key' };
    const signature = base64ToBytes(signatureBase64);
    if (signature.length < 8 || signature.length > 72) {
      return { ok: false, error: 'Signature length is not valid DER' };
    }
    const digest = bitcoinMessageHash(message);
    if (!secp.verifySignatureDER(signature, key, digest)) {
      return { ok: false, error: 'ECDSA signature does not verify' };
    }
    const derived = addressFromPublicKey(key, network);
    const parsed = parseCashAddress(address, network);
    if (parsed.error) return { ok: false, error: parsed.error, derivedAddress: derived };
    if (parsed.address !== derived) {
      return {
        ok: false,
        error: 'Address does not match the BCH public key',
        derivedAddress: derived,
        claimedAddress: parsed.address,
      };
    }
    return {
      ok: true,
      derivedAddress: derived,
      digestHex: bytesToHex(digest),
      publicKeyHex: bytesToHex(key),
    };
  } catch (error) {
    return { ok: false, error: error instanceof Error ? error.message : String(error) };
  }
}

/** True when a BCH pubkey and a Nostr x-only pubkey are from the same key. */
export function sameUnderlyingKey(bchPublicKeyHex, nostrPublicKeyHex) {
  if (!isHex(bchPublicKeyHex, 33) || !isHex(nostrPublicKeyHex, 32)) return false;
  return bchPublicKeyHex.slice(2).toLowerCase() === nostrPublicKeyHex.toLowerCase();
}
