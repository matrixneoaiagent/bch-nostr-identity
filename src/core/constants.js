/**
 * Shared protocol constants for the BCH x Nostr identity proof of concept.
 *
 * The protocol is deliberately small: a Nostr addressable event (NIP-78,
 * kind 30078) carries a JSON identity document. The document contains a
 * Bitcoin Cash message signature which commits to both public keys.
 */

export const PROTOCOL_NAME = 'bch-nostr-identity';
export const PROTOCOL_VERSION = 1;

/** NIP-78 application data, addressable by the `d` tag below. */
export const IDENTITY_EVENT_KIND = 30078;
export const IDENTITY_D_TAG = 'bch-identity';
export const IDENTITY_TAG = 'bch-nostr-identity';

/** NIP-42 style authentication event, kept ephemeral (never published). */
export const AUTH_EVENT_KIND = 22242;

export const ATTESTATION_EVENT_KIND = 30078;
export const ATTESTATION_TAG = 'bch-nostr-attestation';

export const BCH_MESSAGE_MAGIC = 'Bitcoin Signed Message:\n';
export const BCH_SIGNATURE_ALGORITHM = 'ecdsa-secp256k1-der-base64';
export const BCH_MESSAGE_PREFIX_ID = 'bitcoin-signed-message';

export const IDENTITY_TYPE = 'bch-nostr-identity';
export const AUTH_TYPE = 'bch-nostr-auth-response';
export const CHALLENGE_TYPE = 'bch-nostr-auth-challenge';
export const ATTESTATION_TYPE = 'bch-nostr-attestation';

export const NETWORKS = {
  mainnet: {
    id: 'mainnet',
    label: 'BCH mainnet',
    cashAddressPrefix: 'bitcoincash',
    wifType: 'mainnet',
    explorer: 'https://explorer.bitcoin.com/address/',
  },
  testnet: {
    id: 'testnet',
    label: 'BCH testnet',
    cashAddressPrefix: 'bchtest',
    wifType: 'testnet',
    explorer: 'https://explorer.bitcoin.com/address/',
  },
};

export const DEFAULT_RELAYS = [
  'wss://relay.damus.io',
  'wss://nos.lol',
  'wss://relay.primal.net',
];

export const LOCAL_RELAY = 'ws://127.0.0.1:7799';

export const LIMITS = {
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
  attestationClaim: 512,
};

/** Nostr kinds are integers; keep a readable map for the UI. */
export const KIND_LABELS = {
  [IDENTITY_EVENT_KIND]: 'NIP-78 identity document',
  [AUTH_EVENT_KIND]: 'NIP-42 authentication response',
};
