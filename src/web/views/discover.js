/** Discovery view: query relays by npub, CashAddr or event ID. */
import { discoverIdentity } from '../../core/index.js';
import {
  $,
  esc,
  setHtml,
  setText,
  shorten,
  showToast,
} from '../lib/dom.js';

export function initDiscover(ctx) {
  const { state } = ctx;
  const queryInput = $('#discoverQuery');
  const button = $('#discoverButton');
  const status = $('#discoverStatus');
  const results = $('#discoverResults');

  async function discover(rawQuery) {
    const query = String(rawQuery || '').trim();
    if (!query) {
      showToast('Enter an npub, CashAddr or event ID', true);
      return;
    }
    if (state.relays.length === 0) {
      showToast('Add at least one relay in the sidebar', true);
      return;
    }
    button.disabled = true;
    status.className = 'status-line';
    status.textContent = `Querying ${state.relays.length} relay(s)…`;
    results.innerHTML = '';
    ctx.log(`Discovering ${shorten(query, 16, 10)} via ${state.relays.length} relay(s)`, 'info');
    try {
      const discovery = await discoverIdentity(state.relays, query, { maxWaitMs: 7000 });
      state.discovered = discovery.candidates;
      if (!discovery.candidates.length) {
        status.className = 'status-line is-error';
        status.textContent = `No identity events found (${discovery.query.type}).`;
        results.innerHTML = `
          <div class="card explainer">
            <h3>Nothing found</h3>
            <p class="muted">Try another relay, publish an identity first, or paste the signed event directly into <strong>Verify</strong>. Discovery filters use the NIP-01 <code>#bch</code>, <code>#d</code> and <code>authors</code> tags.</p>
          </div>`;
        if (discovery.errors.length) ctx.log(`Discovery errors: ${discovery.errors.join('; ')}`, 'error');
        return;
      }
      const valid = discovery.candidates.filter((candidate) => candidate.result.ok).length;
      status.textContent = `Found ${discovery.candidates.length} candidate(s), ${valid} cryptographically valid · query type: ${discovery.query.type}`;
      renderCandidates(discovery.candidates);
      ctx.log(`Discovery returned ${discovery.candidates.length} candidate(s), ${valid} valid`, valid ? 'ok' : 'error');
    } catch (error) {
      status.className = 'status-line is-error';
      status.textContent = `Discovery failed: ${error.message}`;
      ctx.log(`Discovery failed: ${error.message}`, 'error');
    } finally {
      button.disabled = false;
    }
  }

  function renderCandidates(candidates) {
    results.innerHTML = candidates.map((candidate, index) => {
      const result = candidate.result;
      const identity = result.identity;
      const name = identity?.displayName || 'Unnamed identity';
      const warnings = result.warnings || [];
      const errors = result.errors || [];
      return `
        <article class="result-item ${result.ok ? '' : 'invalid'}" data-candidate="${index}">
          <div class="result-head">
            <div>
              <h4>${esc(name)}</h4>
              <div class="hint">${esc(identity?.network || candidate.event.kind)} · event ${esc(shorten(candidate.event.id))}</div>
            </div>
            <span class="badge ${result.ok ? 'badge-valid' : 'badge-invalid'}">${result.ok ? '✓ verified' : '✗ invalid'}</span>
          </div>
          <div class="result-meta">
            <div>Nostr <code>${esc(identity?.npub || candidate.event.pubkey)}</code></div>
            <div>BCH <code>${esc(identity?.bchAddress || '—')}</code></div>
            <div>Created <code>${esc(identity?.createdAtIso || new Date(candidate.event.created_at * 1000).toISOString())}</code></div>
            <div>Identity <code>${esc(identity?.identityId || '—')}</code></div>
          </div>
          ${errors.length ? `<ul class="result-errors">${errors.map((error) => `<li>${esc(error)}</li>`).join('')}</ul>` : ''}
          ${warnings.length ? `<ul class="result-warnings">${warnings.map((warning) => `<li>${esc(warning)}</li>`).join('')}</ul>` : ''}
          <div class="result-actions">
            <button class="btn btn-small" data-action="verify" data-index="${index}">Verify details</button>
            ${result.ok ? `<button class="btn btn-small" data-action="active" data-index="${index}">Use for authentication</button>` : ''}
            ${result.ok ? `<button class="btn btn-small btn-quiet" data-action="pay" data-index="${index}">Pay this identity</button>` : ''}
            ${identity ? `<button class="btn btn-small btn-quiet" data-action="copy" data-index="${index}">Copy npub</button>` : ''}
          </div>
        </article>`;
    }).join('');
  }

  results.addEventListener('click', (event) => {
    const actionButton = event.target.closest('button[data-action]');
    if (!actionButton) return;
    const candidate = state.discovered?.[Number(actionButton.dataset.index)];
    if (!candidate) return;
    if (actionButton.dataset.action === 'verify') ctx.showVerification(candidate.event);
    else if (actionButton.dataset.action === 'active') {
      ctx.setActive(candidate.event, candidate.result);
      ctx.log(`Selected ${shorten(candidate.event.id)} as the active identity`, 'ok');
      showToast('Selected for authentication');
    } else if (actionButton.dataset.action === 'pay') {
      ctx.openPay(candidate.result.identity.npub);
    } else if (actionButton.dataset.action === 'copy' && candidate.result.identity) {
      navigator.clipboard?.writeText(candidate.result.identity.npub);
      showToast('npub copied');
    }
  });

  button.addEventListener('click', () => discover(queryInput.value));
  queryInput.addEventListener('keydown', (event) => {
    if (event.key === 'Enter') discover(queryInput.value);
  });

  $('#queryMyNpub').addEventListener('click', () => {
    if (!state.nostr) {
      showToast('Generate a Nostr key first', true);
      return;
    }
    queryInput.value = state.nostr.npub;
    discover(queryInput.value);
  });

  $('#queryMyAddress').addEventListener('click', () => {
    if (!state.bch) {
      showToast('Generate a BCH key first', true);
      return;
    }
    queryInput.value = state.bch.address;
    discover(queryInput.value);
  });

  $('#queryDemo').addEventListener('click', async () => {
    try {
      const response = await fetch('./demo-event.json', { cache: 'no-store' });
      if (!response.ok) throw new Error(`demo-event.json not found (${response.status})`);
      const event = await response.json();
      ctx.showVerification(event);
      showToast('Demo event loaded into Verify');
    } catch (error) {
      showToast(error.message, true);
      ctx.log(`Demo event load failed: ${error.message}`, 'error');
    }
  });

  ctx.discover = { run: discover, render: renderCandidates };
  setText('#discoverStatus', '');
  setHtml('#discoverResults', '');
}
