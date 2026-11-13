/** Verification view: full checklist for a pasted event. */
import { verifyIdentityJson } from '../../core/index.js';
import {
  $,
  checksHtml,
  copyText,
  esc,
  showToast,
  summaryHtml,
} from '../lib/dom.js';

export function initVerify(ctx) {
  const { state } = ctx;
  const input = $('#verifyInput');
  const resultRoot = $('#verifyResult');
  const button = $('#verifyButton');

  function render(result) {
    state.lastVerified = result;
    const identity = result.identity;
    const name = identity?.displayName || 'Identity event';
    const errors = result.errors || [];
    const warnings = result.warnings || [];
    resultRoot.innerHTML = `
      <article class="card result-card">
        <div class="card-top">
          <div>
            <span class="eyebrow">Verification result</span>
            <h3>${esc(name)}</h3>
          </div>
          <span class="badge ${result.ok ? 'badge-valid' : 'badge-invalid'}" data-testid="verify-badge">${result.ok ? '✓ valid identity' : '✗ verification failed'}</span>
        </div>
        ${identity ? `<div class="identity-summary">${summaryHtml([
          { label: 'Identity ID', value: identity.identityId },
          { label: 'Nostr npub', value: identity.npub },
          { label: 'BCH address', value: identity.bchAddress },
          { label: 'BCH public key', value: identity.bchPublicKey },
          { label: 'Network', value: identity.network },
          { label: 'Created', value: identity.createdAtIso },
        ])}</div>` : ''}
        ${errors.length ? `<ul class="result-errors">${errors.map((error) => `<li>${esc(error)}</li>`).join('')}</ul>` : ''}
        ${warnings.length ? `<ul class="result-warnings">${warnings.map((warning) => `<li>${esc(warning)}</li>`).join('')}</ul>` : ''}
        <div class="check-grid">${checksHtml(result.checks)}</div>
        <div class="actions wrap">
          ${result.ok ? '<button class="btn btn-primary btn-small" data-action="active">Use for authentication</button>' : ''}
          ${identity ? '<button class="btn btn-small" data-action="discover">Discover via relays</button>' : ''}
          <button class="btn btn-small btn-quiet" data-action="copy">Copy event JSON</button>
        </div>
      </article>`;
    resultRoot.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }

  function runVerify(text) {
    button.disabled = true;
    try {
      const result = verifyIdentityJson(text ?? input.value);
      render(result);
      if (result.ok) {
        ctx.log(`Verified ${result.identity.identityId} (${result.checks.length} checks)`, 'ok');
        showToast('Identity verified');
      } else {
        ctx.log(`Verification failed: ${(result.errors || []).join('; ') || 'invalid input'}`, 'error');
        showToast('Verification failed', true);
      }
      return result;
    } catch (error) {
      ctx.log(`Verification error: ${error.message}`, 'error');
      showToast(error.message, true);
      return null;
    } finally {
      button.disabled = false;
    }
  }

  button.addEventListener('click', () => runVerify());
  $('#clearVerify').addEventListener('click', () => {
    input.value = '';
    resultRoot.innerHTML = '';
    state.lastVerified = null;
  });

  $('#loadDemoEvent').addEventListener('click', async () => {
    try {
      const response = await fetch('./demo-event.json', { cache: 'no-store' });
      if (!response.ok) throw new Error(`demo-event.json not found (${response.status})`);
      const event = await response.json();
      input.value = JSON.stringify(event, null, 2);
      runVerify(input.value);
    } catch (error) {
      ctx.log(`Demo event load failed: ${error.message}`, 'error');
      showToast(error.message, true);
    }
  });

  resultRoot.addEventListener('click', (event) => {
    const action = event.target.closest('button[data-action]')?.dataset.action;
    if (!action) return;
    const result = state.lastVerified;
    if (action === 'active' && result?.ok) {
      ctx.setActive(result.event, result);
      showToast('Selected for authentication');
    } else if (action === 'discover' && result?.identity) {
      ctx.go('discover');
      $('#discoverQuery').value = result.identity.npub;
      ctx.discover?.run(result.identity.npub);
    } else if (action === 'copy') {
      copyText(JSON.stringify(result?.event || JSON.parse(input.value || '{}'), null, 2));
    }
  });

  ctx.showVerification = (eventOrText) => {
    input.value = typeof eventOrText === 'string' ? eventOrText : JSON.stringify(eventOrText, null, 2);
    ctx.go('verify');
    runVerify(input.value);
  };
  ctx.verify = { run: runVerify, render };
}
