/** Identity creation view: keys, binding statement, signed event, publish. */
import {
  buildBindingMessage,
  createIdentity,
  nowSeconds,
  publishEvent,
  verifyIdentityEvent,
} from '../../core/index.js';
import { bchKeyFromPrivate } from '../../core/bch.js';
import {
  $,
  checksHtml,
  copyText,
  downloadFile,
  esc,
  showToast,
  shorten,
  summaryHtml,
} from '../lib/dom.js';
import { importBch, importNostr, newBchKey, newNostrKey } from '../lib/store.js';

export function initIdentity(ctx) {
  const { state } = ctx;
  const revealed = new Set();
  // The preview timestamp is reused for the signed event so the text shown to
  // the user is byte-identical to the text the BCH key signs.
  let previewCreatedAt = nowSeconds();

  const elements = {
    bchAddress: $('#bchAddress'),
    bchPubkey: $('#bchPubkey'),
    bchWif: $('#bchWif'),
    bchDot: $('#bchDot'),
    nostrNpub: $('#nostrNpub'),
    nostrPubkey: $('#nostrPubkey'),
    nostrNsec: $('#nostrNsec'),
    nostrDot: $('#nostrDot'),
    bindingPreview: $('#bindingPreview'),
    bindingStatus: $('#bindingStatus'),
    createButton: $('#createIdentity'),
    createHint: $('#createHint'),
    result: $('#identityResult'),
    resultTitle: $('#identityResultTitle'),
    badge: $('#identityValidBadge'),
    summary: $('#identitySummary'),
    checks: $('#identityChecks'),
    eventJson: $('#identityEventJson'),
    publishResults: $('#publishResults'),
    publishButton: $('#publishIdentity'),
  };

  if (state.displayName) $('#displayName').value = state.displayName;
  if (state.about) $('#about').value = state.about;
  $('#networkSelect').value = state.network;

  function secretText(value, isRevealed) {
    return isRevealed ? value : '••••••••••••••••••••••••';
  }

  function renderKeys() {
    const hasBch = Boolean(state.bch);
    const hasNostr = Boolean(state.nostr);
    elements.bchAddress.textContent = hasBch ? state.bch.address : 'Not generated';
    elements.bchPubkey.textContent = hasBch ? shorten(state.bch.publicKeyHex, 14, 10) : '—';
    elements.bchWif.textContent = hasBch ? secretText(state.bch.wif, revealed.has('bchWif')) : '—';
    elements.bchWif.classList.toggle('is-revealed', revealed.has('bchWif'));
    elements.bchDot.classList.toggle('is-on', hasBch);
    elements.nostrNpub.textContent = hasNostr ? state.nostr.npub : 'Not generated';
    elements.nostrPubkey.textContent = hasNostr ? shorten(state.nostr.publicKey, 14, 10) : '—';
    elements.nostrNsec.textContent = hasNostr ? secretText(state.nostr.nsec, revealed.has('nostrNsec')) : '—';
    elements.nostrNsec.classList.toggle('is-revealed', revealed.has('nostrNsec'));
    elements.nostrDot.classList.toggle('is-on', hasNostr);
    const ready = hasBch && hasNostr;
    elements.createButton.disabled = !ready;
    elements.createHint.textContent = ready
      ? 'Keys stay in this tab. Signing is local.'
      : 'Generate both keys first.';
    renderBinding();
  }

  function renderBinding() {
    if (state.identityResult?.ok) {
      elements.bindingPreview.textContent = state.identityResult.identity.doc.bindingMessage;
      elements.bindingStatus.textContent = 'Signed';
      elements.bindingStatus.className = 'badge badge-valid';
      return;
    }
    if (!state.bch || !state.nostr) {
      elements.bindingPreview.textContent = 'Generate or import both keys to preview the binding statement.';
      elements.bindingStatus.textContent = 'Waiting for keys';
      elements.bindingStatus.className = 'badge badge-neutral';
      return;
    }
    const message = buildBindingMessage({
      network: state.network,
      bchAddress: state.bch.address,
      bchPublicKey: state.bch.publicKeyHex,
      nostrPublicKey: state.nostr.publicKey,
      createdAt: previewCreatedAt,
    });
    elements.bindingPreview.textContent = message;
    elements.bindingStatus.textContent = 'Ready to sign';
    elements.bindingStatus.className = 'badge badge-warn';
  }

  function clearOwnIdentity(reason) {
    previewCreatedAt = nowSeconds();
    if (!state.identityEvent) return;
    const oldId = state.identityEvent.id;
    state.identityEvent = null;
    state.identityResult = null;
    state.publishResult = null;
    if (state.activeIdentity?.event?.id === oldId) {
      state.activeIdentity = null;
      ctx.refreshActive();
    }
    if (reason) ctx.log(`Identity ${shorten(oldId)} cleared: ${reason}`, 'info');
  }

  function renderResult() {
    const result = state.identityResult;
    if (!result) {
      elements.result.classList.add('is-hidden');
      return;
    }
    elements.result.classList.remove('is-hidden');
    const identity = result.identity;
    elements.badge.textContent = result.ok ? '✓ valid' : '✗ invalid';
    elements.badge.className = `badge ${result.ok ? 'badge-valid' : 'badge-invalid'}`;
    elements.resultTitle.textContent = result.ok ? 'Signed and self-verified' : 'Proof failed self-verification';
    elements.summary.innerHTML = summaryHtml([
      { label: 'Identity ID', value: identity?.identityId || '—' },
      { label: 'Nostr', value: identity?.npub || '—' },
      { label: 'BCH address', value: identity?.bchAddress || '—' },
      { label: 'Network', value: identity?.network || '—' },
      { label: 'Created', value: identity?.createdAtIso || '—' },
    ]);
    elements.checks.innerHTML = checksHtml(result.checks);
    elements.eventJson.textContent = JSON.stringify(state.identityEvent, null, 2);
    elements.publishButton.disabled = !result.ok || state.relays.length === 0;
    elements.publishResults.innerHTML = '';

    if (state.publishResult?.eventId === state.identityEvent?.id) {
      elements.publishResults.innerHTML = state.publishResult.results.map((relay) => `
        <div class="relay-row ${relay.ok ? 'ok' : 'bad'}">
          <code>${esc(relay.relay)}</code>
          <span class="relay-state">${relay.ok ? 'accepted' : 'failed'} · ${esc(shorten(relay.message, 40, 10))}</span>
        </div>`).join('');
    }
  }

  function applyKeys(nextBch, nextNostr, label) {
    if (state.identityEvent) clearOwnIdentity('key material changed');
    if (nextBch !== undefined) state.bch = nextBch;
    if (nextNostr !== undefined) state.nostr = nextNostr;
    previewCreatedAt = nowSeconds();
    ctx.save();
    renderKeys();
    renderResult();
    ctx.refreshActive();
    ctx.log(label, 'ok');
    showToast(label);
  }

  $('#generateBoth').addEventListener('click', () => {
    try {
      applyKeys(newBchKey(state.network), newNostrKey(), 'Generated independent BCH and Nostr keys');
    } catch (error) {
      ctx.log(`Key generation failed: ${error.message}`, 'error');
      showToast(error.message, true);
    }
  });

  $('#genBch').addEventListener('click', () => {
    try {
      applyKeys(newBchKey(state.network), undefined, 'Generated a new BCH wallet key');
    } catch (error) {
      ctx.log(`BCH key generation failed: ${error.message}`, 'error');
      showToast(error.message, true);
    }
  });

  $('#genNostr').addEventListener('click', () => {
    try {
      applyKeys(undefined, newNostrKey(), 'Generated a new Nostr key');
    } catch (error) {
      ctx.log(`Nostr key generation failed: ${error.message}`, 'error');
      showToast(error.message, true);
    }
  });

  $('#importBch').addEventListener('click', () => {
    try {
      const key = importBch($('#bchWifInput').value, state.network);
      $('#bchWifInput').value = '';
      $('#bchImport').classList.add('is-hidden');
      applyKeys(key, undefined, 'Imported a BCH wallet key from WIF');
    } catch (error) {
      ctx.log(`WIF import failed: ${error.message}`, 'error');
      showToast(error.message, true);
    }
  });

  $('#importNostr').addEventListener('click', () => {
    try {
      const key = importNostr($('#nostrNsecInput').value);
      $('#nostrNsecInput').value = '';
      $('#nostrImport').classList.add('is-hidden');
      applyKeys(undefined, key, 'Imported a Nostr key');
    } catch (error) {
      ctx.log(`Nostr import failed: ${error.message}`, 'error');
      showToast(error.message, true);
    }
  });

  document.querySelectorAll('[data-toggle]').forEach((button) => {
    button.addEventListener('click', () => {
      const element = document.getElementById(button.dataset.toggle);
      if (element) element.classList.toggle('is-hidden');
    });
  });

  document.querySelectorAll('[data-reveal]').forEach((button) => {
    button.addEventListener('click', () => {
      const id = button.dataset.reveal;
      if (revealed.has(id)) revealed.delete(id);
      else revealed.add(id);
      button.textContent = revealed.has(id) ? 'hide' : 'reveal';
      renderKeys();
    });
  });

  document.querySelectorAll('[data-copy]').forEach((button) => {
    button.addEventListener('click', () => {
      const id = button.dataset.copy;
      const value = id === 'bchWif' ? state.bch?.wif : id === 'nostrNsec' ? state.nostr?.nsec : '';
      if (value) copyText(value, 'Secret copied — keep it offline');
      else showToast('Nothing to copy yet', true);
    });
  });

  $('#networkSelect').addEventListener('change', () => {
    const next = $('#networkSelect').value;
    if (next === state.network) return;
    state.network = next;
    previewCreatedAt = nowSeconds();
    try {
      if (state.bch) state.bch = bchKeyFromPrivate(state.bch.privateKey, next);
    } catch (error) {
      ctx.log(`Network change failed: ${error.message}`, 'error');
      return;
    }
    clearOwnIdentity(`switched to ${next}`);
    ctx.save();
    ctx.updateNetwork();
    renderKeys();
    renderResult();
    ctx.refreshActive();
    ctx.log(`Network set to ${next}${state.bch ? `; address is now ${state.bch.address}` : ''}`, 'info');
  });

  $('#displayName').addEventListener('input', () => {
    state.displayName = $('#displayName').value;
    ctx.save();
  });
  $('#about').addEventListener('input', () => {
    state.about = $('#about').value;
    ctx.save();
  });

  $('#createIdentity').addEventListener('click', () => {
    if (!state.bch || !state.nostr) return;
    try {
      const created = createIdentity({
        bchPrivateKey: state.bch.privateKey,
        nostrSecretKey: state.nostr.secretKey,
        network: state.network,
        createdAt: state.identityResult?.identity?.createdAt ?? previewCreatedAt,
        relays: state.relays,
        displayName: $('#displayName').value,
        about: $('#about').value,
      });
      const result = verifyIdentityEvent(created.event);
      if (!result.ok) throw new Error(result.errors.join('; ') || 'Self-verification failed');
      state.identityEvent = created.event;
      state.identityResult = result;
      state.publishResult = null;
      previewCreatedAt = created.doc.createdAt;
      state.displayName = $('#displayName').value;
      state.about = $('#about').value;
      ctx.setActive(created.event, result, { persist: false });
      ctx.save();
      renderKeys();
      renderResult();
      ctx.log(`Created identity ${shorten(created.event.id)} — ${result.checks.length} checks passed`, 'ok');
      showToast('Identity proof created and self-verified');
      elements.result.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
    } catch (error) {
      ctx.log(`Identity creation failed: ${error.message}`, 'error');
      showToast(error.message, true);
    }
  });

  elements.publishButton.addEventListener('click', async () => {
    if (!state.identityEvent) return;
    if (state.relays.length === 0) {
      showToast('Add at least one relay in the sidebar first', true);
      return;
    }
    const button = elements.publishButton;
    const original = button.textContent;
    button.disabled = true;
    button.textContent = 'Publishing…';
    ctx.log(`Publishing ${shorten(state.identityEvent.id)} to ${state.relays.length} relay(s)…`, 'info');
    try {
      const result = await publishEvent(state.identityEvent, state.relays, { timeoutMs: 10000 });
      state.publishResult = result;
      for (const relay of result.results) {
        ctx.log(`relay ${relay.ok ? 'accepted' : 'failed'}: ${relay.relay} ${relay.message}`, relay.ok ? 'ok' : 'error');
      }
      showToast(result.accepted > 0
        ? `Published: ${result.accepted}/${result.total} relays accepted`
        : 'No relay accepted the event', result.accepted === 0);
      renderResult();
    } catch (error) {
      ctx.log(`Publish failed: ${error.message}`, 'error');
      showToast(error.message, true);
    } finally {
      button.textContent = original;
      button.disabled = !state.identityResult?.ok || state.relays.length === 0;
    }
  });

  $('#copyIdentityEvent').addEventListener('click', () => {
    if (state.identityEvent) copyText(JSON.stringify(state.identityEvent, null, 2));
  });

  $('#downloadIdentityEvent').addEventListener('click', () => {
    if (state.identityEvent) downloadFile(`bch-nostr-identity-${state.identityEvent.id.slice(0, 8)}.json`, JSON.stringify(state.identityEvent, null, 2));
  });

  // Public hook for the CLI-style verification from the console, useful in demos.
  ctx.identity = {
    render: () => { renderKeys(); renderResult(); },
    getEvent: () => state.identityEvent,
    getVerification: () => state.identityResult,
  };

  renderKeys();
  renderResult();
  ctx.save();
}
