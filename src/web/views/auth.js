/** Challenge-response login demo. */
import {
  createAuthChallenge,
  createAuthResponse,
  parseChallenge,
  verifyAuthResponse,
} from '../../core/index.js';
import {
  $,
  checksHtml,
  copyText,
  esc,
  shorten,
  showToast,
} from '../lib/dom.js';
import { saveUsedChallenges } from '../lib/store.js';

function isHeldByCurrentKeys(state, identity) {
  return Boolean(
    state.bch
    && state.nostr
    && identity
    && state.bch.publicKeyHex === identity.bchPublicKey
    && state.nostr.publicKey === identity.nostrPublicKey,
  );
}

export function initAuth(ctx) {
  const { state } = ctx;
  const banner = $('#authActiveBanner');
  const holderBadge = $('#holderBadge');
  const signButton = $('#signChallenge');
  const challengeOut = $('#challengeOut');
  const challengeIn = $('#challengeIn');
  const responseOut = $('#authResponseOut');
  const responseInput = $('#authResponseInput');

  function renderActive() {
    const active = state.activeIdentity;
    if (!active?.result?.ok) {
      banner.className = 'active-banner';
      banner.textContent = 'No active identity. Create one, or verify an event and use it for authentication.';
      holderBadge.textContent = 'no keys';
      holderBadge.className = 'badge badge-neutral';
      signButton.disabled = true;
      return;
    }
    const identity = active.result.identity;
    const held = isHeldByCurrentKeys(state, identity);
    banner.className = 'active-banner has-identity';
    banner.innerHTML = `Active identity: <strong>${esc(identity.displayName || 'Unnamed')}</strong> · <code>${esc(shorten(identity.npub, 18, 10))}</code> · <code>${esc(shorten(identity.bchAddress, 18, 10))}</code> ${held ? '' : '<span class="badge badge-warn badge-inline">view only</span>'}`;
    holderBadge.textContent = held ? 'keys loaded' : 'view only';
    holderBadge.className = `badge ${held ? 'badge-valid' : 'badge-warn'}`;
    signButton.disabled = !held;
  }

  $('#generateChallenge').addEventListener('click', () => {
    try {
      const challenge = createAuthChallenge({ domain: $('#authDomain').value });
      state.challenge = challenge;
      const text = JSON.stringify(challenge, null, 2);
      challengeOut.textContent = text;
      challengeIn.value = text;
      ctx.log(`Generated auth challenge for ${challenge.domain} (5 min TTL)`, 'info');
      showToast('Challenge generated — hand it to the identity holder');
    } catch (error) {
      ctx.log(`Challenge generation failed: ${error.message}`, 'error');
      showToast(error.message, true);
    }
  });

  $('#copyChallenge').addEventListener('click', () => {
    if (!challengeOut.textContent || challengeOut.textContent === 'No challenge yet.') {
      showToast('Generate a challenge first', true);
      return;
    }
    copyText(challengeOut.textContent);
  });

  $('#useGeneratedChallenge').addEventListener('click', () => {
    if (!state.challenge) {
      showToast('Generate a challenge first', true);
      return;
    }
    challengeIn.value = JSON.stringify(state.challenge, null, 2);
    showToast('Challenge copied into the holder panel');
  });

  signButton.addEventListener('click', () => {
    if (!state.activeIdentity?.result?.ok) {
      showToast('Select a verified identity first', true);
      return;
    }
    if (!isHeldByCurrentKeys(state, state.activeIdentity.result.identity)) {
      showToast('This identity is view-only; its keys are not in this browser', true);
      return;
    }
    if (!state.nostr || !state.bch) {
      showToast('No local keys available', true);
      return;
    }
    try {
      const parsed = parseChallenge(challengeIn.value);
      if (!parsed.ok) throw new Error(parsed.error);
      const response = createAuthResponse({
        identityEvent: state.activeIdentity.event,
        bchKey: state.bch,
        nostrKey: state.nostr,
        challenge: parsed.challenge,
      });
      state.authResponse = response.event;
      responseOut.textContent = JSON.stringify(response.event, null, 2);
      ctx.log(`Signed challenge ${shorten(parsed.challenge.challenge, 10, 6)} with both keys`, 'ok');
      showToast('Authentication response signed');
    } catch (error) {
      ctx.log(`Auth signing failed: ${error.message}`, 'error');
      showToast(error.message, true);
    }
  });

  function renderAuthResult(result) {
    const root = $('#authVerifyResult');
    if (!result) {
      root.innerHTML = '';
      return;
    }
    const session = result.session;
    root.innerHTML = `
      <div class="card auth-result-card">
        <div class="card-top">
          <div><span class="eyebrow">Login result</span><h3>${result.ok ? 'Authenticated' : 'Authentication rejected'}</h3></div>
          <span class="badge ${result.ok ? 'badge-valid' : 'badge-invalid'}">${result.ok ? '✓ session open' : '✗ denied'}</span>
        </div>
        ${session ? `<div class="identity-summary">${[
          ['Session identity', session.displayName || session.identityId],
          ['Nostr npub', session.npub],
          ['BCH address', session.bchAddress],
          ['Domain', session.domain],
          ['Challenge', session.challenge],
          ['Auth event', session.authEventId],
        ].map(([label, value]) => `<div class="kv"><span>${esc(label)}</span><code>${esc(value)}</code></div>`).join('')}</div>` : ''}
        ${result.errors?.length ? `<ul class="result-errors">${result.errors.map((error) => `<li>${esc(error)}</li>`).join('')}</ul>` : ''}
        <div class="check-grid">${checksHtml(result.checks)}</div>
      </div>`;
    root.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }

  $('#verifyAuth').addEventListener('click', () => {
    const active = state.activeIdentity;
    if (!active?.result?.ok) {
      showToast('No verified identity selected', true);
      return;
    }
    const parsedChallenge = parseChallenge(challengeOut.textContent);
    if (!parsedChallenge.ok) {
      showToast(parsedChallenge.error, true);
      return;
    }
    try {
      const used = new Set(state.usedChallenges || []);
      const result = verifyAuthResponse({
        response: responseInput.value,
        identityResult: active.result,
        challenge: parsedChallenge.challenge,
        usedChallenges: used,
      });
      if (result.ok) {
        state.usedChallenges.push(parsedChallenge.challenge.challenge);
        state.usedChallenges = state.usedChallenges.slice(-200);
        saveUsedChallenges(state);
        ctx.log(`Login succeeded for ${shorten(result.session.npub, 16, 8)} at ${result.session.domain}`, 'ok');
        showToast('Login verified — challenge consumed');
      } else {
        ctx.log(`Login rejected: ${(result.errors || []).join('; ') || 'invalid response'}`, 'error');
        showToast('Login rejected', true);
      }
      renderAuthResult(result);
    } catch (error) {
      ctx.log(`Auth verification error: ${error.message}`, 'error');
      showToast(error.message, true);
    }
  });

  $('#copyAuthResponse').addEventListener('click', () => {
    if (!state.authResponse) {
      showToast('Sign a challenge first', true);
      return;
    }
    copyText(responseOut.textContent);
  });

  $('#sendToVerifier').addEventListener('click', () => {
    if (!state.authResponse) {
      showToast('Sign a challenge first', true);
      return;
    }
    responseInput.value = responseOut.textContent;
    showToast('Response delivered to the verifier panel');
    ctx.log('Auth response passed to the verifier (same-tab simulation)', 'info');
  });

  ctx.auth = { renderActive };
  renderActive();
}
