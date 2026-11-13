/** Application entry point: state, navigation, shared UI. */
import {
  DEFAULT_RELAYS,
  normalizeRelays,
  verifyIdentityEvent,
  validateRelayUrl,
} from '../core/index.js';
import {
  $,
  $$,
  esc,
  formatTime,
  shorten,
  showToast,
} from './lib/dom.js';
import { clearSession, loadState, saveState, saveUsedChallenges } from './lib/store.js';
import { initIdentity } from './views/identity.js';
import { initDiscover } from './views/discover.js';
import { initVerify } from './views/verify.js';
import { initAuth } from './views/auth.js';
import { initPay } from './views/pay.js';

const state = loadState();
if (!Array.isArray(state.relays) || state.relays.length === 0) state.relays = [...DEFAULT_RELAYS];
state.relays = normalizeRelays(state.relays);
if (!Array.isArray(state.usedChallenges)) state.usedChallenges = [];
state.log = [];

const ctx = {
  state,
  save() {
    saveState(state);
    saveUsedChallenges(state);
  },
  log(message, type = 'info') {
    state.log.push({ at: Date.now(), message: String(message), type });
    if (state.log.length > 120) state.log.shift();
    renderLog();
  },
  toast(message, isError = false) {
    showToast(message, isError);
  },
  go(tab) {
    activateTab(tab);
  },
  setActive(event, result, { persist = true } = {}) {
    state.activeIdentity = { event, result };
    if (persist) ctx.save();
    renderActive();
    ctx.auth?.renderActive();
  },
  refreshActive() {
    renderActive();
    ctx.auth?.renderActive();
  },
  updateNetwork() {
    const pill = $('#networkPill');
    pill.textContent = state.network === 'mainnet' ? 'MAINNET' : 'TESTNET';
    pill.classList.toggle('pill-live', state.network === 'mainnet');
    pill.classList.toggle('pill-warn', state.network !== 'mainnet');
  },
  openPay(query) {
    activateTab('pay');
    ctx.pay?.setQuery(query);
    ctx.pay?.resolve(query);
  },
};

function heldByCurrentKeys() {
  const identity = state.activeIdentity?.result?.identity;
  return Boolean(
    identity
    && state.bch
    && state.nostr
    && state.bch.publicKeyHex === identity.bchPublicKey
    && state.nostr.publicKey === identity.nostrPublicKey,
  );
}

function renderActive() {
  const root = $('#activeIdentity');
  const dot = $('#activeDot');
  const active = state.activeIdentity;
  if (!active?.result?.ok) {
    root.textContent = 'No identity selected.';
    dot.classList.remove('is-on');
    return;
  }
  const identity = active.result.identity;
  const held = heldByCurrentKeys();
  dot.classList.add('is-on');
  root.innerHTML = `
    <strong>${esc(identity.displayName || 'Unnamed identity')}</strong>
    <code>${esc(identity.npub)}</code>
    <code>${esc(identity.bchAddress)}</code>
    <span class="badge ${held ? 'badge-valid' : 'badge-warn'} badge-inline">${held ? 'keys held here' : 'view only'}</span>`;
}

function renderRelays() {
  const root = $('#relayList');
  $('#relayCount').textContent = String(state.relays.length);
  if (state.relays.length === 0) {
    root.innerHTML = '<p class="hint">No relays configured. Add one to publish or discover.</p>';
    return;
  }
  root.innerHTML = state.relays.map((relay, index) => `
    <div class="relay-item">
      <span class="status-dot is-on"></span>
      <span class="relay-url" title="${esc(relay)}">${esc(relay)}</span>
      <button class="relay-x" data-remove-relay="${index}" title="Remove relay" aria-label="Remove relay">×</button>
    </div>`).join('');
  ctx.identity?.render();
}

function addRelay(raw) {
  const valid = validateRelayUrl(raw);
  if (!valid) {
    showToast('Enter a valid ws:// or wss:// relay URL', true);
    return;
  }
  if (state.relays.includes(valid)) {
    showToast('Relay already configured', true);
    return;
  }
  if (state.relays.length >= 12) {
    showToast('Relay limit reached (12)', true);
    return;
  }
  state.relays.push(valid);
  ctx.save();
  renderRelays();
  ctx.log(`Added relay ${valid}`, 'info');
  showToast('Relay added');
}

function renderLog() {
  const root = $('#log');
  if (!root) return;
  root.innerHTML = state.log.slice(-60).map((entry) => `
    <div class="log-entry ${entry.type === 'error' ? 'error' : entry.type === 'ok' ? 'ok' : ''}">
      <time>${formatTime(entry.at)}</time>
      <span>${esc(entry.message)}</span>
    </div>`).join('');
  root.scrollTop = root.scrollHeight;
}

function activateTab(tab) {
  const allowed = ['identity', 'discover', 'verify', 'auth', 'pay'];
  const target = allowed.includes(tab) ? tab : 'identity';
  $$('.tab').forEach((button) => button.classList.toggle('is-active', button.dataset.tab === target));
  $$('.tab-panel').forEach((panel) => panel.classList.toggle('is-active', panel.id === `panel-${target}`));
  if (location.hash.slice(1) !== target) {
    history.replaceState(null, '', `#${target}`);
  }
  if (target === 'auth') ctx.auth?.renderActive();
}

// Sidebar relay management.
$('#addRelay').addEventListener('click', () => {
  const input = $('#relayInput');
  addRelay(input.value);
  input.value = '';
});
$('#relayInput').addEventListener('keydown', (event) => {
  if (event.key === 'Enter') {
    addRelay(event.target.value);
    event.target.value = '';
  }
});
$('#relayList').addEventListener('click', (event) => {
  const button = event.target.closest('[data-remove-relay]');
  if (!button) return;
  const index = Number(button.dataset.removeRelay);
  const removed = state.relays.splice(index, 1)[0];
  ctx.save();
  renderRelays();
  ctx.log(`Removed relay ${removed}`, 'info');
});

$('#clearLog').addEventListener('click', () => {
  state.log = [];
  renderLog();
});

$('#clearSession').addEventListener('click', () => {
  if (!window.confirm('Clear keys, identity and settings from this browser?')) return;
  clearSession();
  window.location.reload();
});

$$('.tab').forEach((button) => {
  button.addEventListener('click', () => activateTab(button.dataset.tab));
});
window.addEventListener('hashchange', () => activateTab(location.hash.slice(1)));

// Restore a previously created identity from this browser.
if (state.identityEvent) {
  const result = verifyIdentityEvent(state.identityEvent);
  state.identityResult = result;
  if (result.ok) {
    state.activeIdentity = { event: state.identityEvent, result };
  }
}

ctx.updateNetwork();
renderRelays();
renderActive();

initDiscover(ctx);
initVerify(ctx);
initAuth(ctx);
initPay(ctx);
initIdentity(ctx);

ctx.log('Session ready. Keys and signing stay in this tab.', 'ok');
if (state.identityResult) {
  ctx.log(state.identityResult.ok
    ? `Restored identity ${shorten(state.identityEvent.id)} from this browser`
    : 'Stored identity failed verification; keys are still available', state.identityResult.ok ? 'ok' : 'error');
}
renderLog();
ctx.auth?.renderActive();

activateTab(location.hash.slice(1) || 'identity');

// Small, read-only test hook. No private material is exposed.
window.__bchnostr = {
  getIdentityEvent: () => state.identityEvent,
  getIdentityResult: () => state.identityResult,
  getActiveIdentity: () => state.activeIdentity,
  getPublicState: () => ({
    network: state.network,
    relays: [...state.relays],
    bchAddress: state.bch?.address || null,
    npub: state.nostr?.npub || null,
    identityEventId: state.identityEvent?.id || null,
    identityValid: Boolean(state.identityResult?.ok),
  }),
};
