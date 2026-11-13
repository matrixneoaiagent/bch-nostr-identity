/**
 * Browser session persistence. Keys are stored in localStorage because this
 * is a single-file demo with no backend. That is NOT production-grade key
 * storage; the UI warns about it and offers a one-click clear.
 */
import { bchKeyFromPrivate, generateBchKey, importBchWif } from '../../core/bch.js';
import { generateNostrKey, importNostrSecret, nostrKeyFromSecret } from '../../core/nostr.js';
import { hexToBytes } from '../../core/util.js';

const STORAGE_KEY = 'bchnostr.poc.v1';
const USED_KEY = 'bchnostr.poc.v1.usedChallenges';

export function emptyState() {
  return {
    network: 'mainnet',
    bch: null,
    nostr: null,
    relays: [],
    identityEvent: null,
    identityResult: null,
    activeIdentity: null,
    lastVerified: null,
    challenge: null,
    authResponse: null,
    usedChallenges: [],
    log: [],
  };
}

export function loadState() {
  const state = emptyState();
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) {
      const data = JSON.parse(raw);
      state.network = data.network === 'testnet' ? 'testnet' : 'mainnet';
      if (Array.isArray(data.relays)) state.relays = data.relays;
      if (typeof data.bchPrivateKeyHex === 'string') {
        try {
          state.bch = bchKeyFromPrivate(hexToBytes(data.bchPrivateKeyHex), state.network);
        } catch { state.bch = null; }
      }
      if (typeof data.nostrSecretKeyHex === 'string') {
        try {
          state.nostr = nostrKeyFromSecret(hexToBytes(data.nostrSecretKeyHex));
        } catch { state.nostr = null; }
      }
      state.identityEvent = data.identityEvent || null;
      if (data.displayName) state.displayName = data.displayName;
      if (data.about) state.about = data.about;
    }
  } catch {
    // Corrupt storage is treated as an empty session.
  }
  try {
    const used = JSON.parse(localStorage.getItem(USED_KEY) || '[]');
    if (Array.isArray(used)) state.usedChallenges = used.slice(-200);
  } catch {
    state.usedChallenges = [];
  }
  return state;
}

export function saveState(state) {
  const payload = {
    version: 1,
    network: state.network,
    relays: state.relays,
    bchPrivateKeyHex: state.bch?.privateKeyHex || null,
    nostrSecretKeyHex: state.nostr?.secretKeyHex || null,
    identityEvent: state.identityEvent || null,
    displayName: state.displayName || '',
    about: state.about || '',
  };
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(payload));
  } catch {
    // Storage may be disabled (private mode/quota). The app still works in-memory.
  }
}

export function saveUsedChallenges(state) {
  try {
    localStorage.setItem(USED_KEY, JSON.stringify((state.usedChallenges || []).slice(-200)));
  } catch {
    // ignore
  }
}

export function clearSession() {
  localStorage.removeItem(STORAGE_KEY);
  localStorage.removeItem(USED_KEY);
}

export function newBchKey(network) {
  return generateBchKey(network);
}

export function newNostrKey() {
  return generateNostrKey();
}

export function importBch(wif, network) {
  return importBchWif(wif, network);
}

export function importNostr(secret) {
  return importNostrSecret(secret);
}
