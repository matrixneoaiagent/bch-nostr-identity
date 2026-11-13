/** Stretch view: BIP21 payment resolution and signed attestations. */
import qrcode from 'qrcode-generator';
import {
  buildPaymentUri,
  createAttestation,
  discoverIdentity,
  parseCashAddress,
  parseNostrPublicKey,
  publishEvent,
  verifyAttestation,
} from '../../core/index.js';
import {
  $,
  checksHtml,
  copyText,
  esc,
  shorten,
  showToast,
  summaryHtml,
} from '../lib/dom.js';

export function initPay(ctx) {
  const { state } = ctx;
  let payIdentity = null;
  let attestationEvent = null;

  function renderPayIdentity(identity) {
    if (!identity) {
      $('#payIdentity').textContent = 'Resolve an identity to get its verified wallet address.';
      $('#generatePayment').disabled = true;
      return;
    }
    $('#payIdentity').innerHTML = `<strong>${esc(identity.displayName || 'Unnamed identity')}</strong><code>${esc(identity.bchAddress)}</code><span class="hint">${esc(identity.npub)} · verified ${esc(identity.network)} identity</span>`;
    $('#generatePayment').disabled = false;
  }

  async function resolvePay(rawQuery) {
    const query = String(rawQuery || $('#payQuery').value || '').trim();
    if (!query) {
      showToast('Enter an npub, address or event ID', true);
      return null;
    }
    if (state.relays.length === 0) {
      showToast('Add a relay first', true);
      return null;
    }
    $('#payIdentity').textContent = 'Resolving identity…';
    ctx.log(`Resolving payee ${shorten(query, 16, 8)}`, 'info');
    try {
      const discovery = await discoverIdentity(state.relays, query, { maxWaitMs: 6500 });
      const candidate = discovery.candidates.find((item) => item.result.ok);
      if (!candidate) {
        renderPayIdentity(null);
        $('#payIdentity').textContent = 'No verified identity found for that query.';
        showToast('No verified identity found', true);
        return null;
      }
      payIdentity = candidate.result.identity;
      renderPayIdentity(payIdentity);
      ctx.log(`Resolved payee to ${payIdentity.bchAddress}`, 'ok');
      return payIdentity;
    } catch (error) {
      renderPayIdentity(null);
      ctx.log(`Payee resolution failed: ${error.message}`, 'error');
      showToast(error.message, true);
      return null;
    }
  }

  $('#resolvePay').addEventListener('click', () => resolvePay());
  $('#payQuery').addEventListener('keydown', (event) => {
    if (event.key === 'Enter') resolvePay();
  });

  $('#generatePayment').addEventListener('click', () => {
    if (!payIdentity) return;
    try {
      const payment = buildPaymentUri({
        address: payIdentity.bchAddress,
        amountBch: $('#payAmount').value,
        label: $('#payLabel').value || payIdentity.displayName || undefined,
        message: `Payment to ${payIdentity.npub}`,
      });
      $('#payUri').textContent = payment.uri;
      const link = $('#payLink');
      link.href = payment.uri;
      link.classList.remove('is-hidden');
      const qr = qrcode(0, 'M');
      qr.addData(payment.uri);
      qr.make();
      $('#payQr').innerHTML = qr.createSvgTag({ cellSize: 4, margin: 0 });
      ctx.log(`Payment link for ${shorten(payment.address, 18, 8)}${payment.amountBch ? ` · ${payment.amountBch} BCH` : ''}`, 'ok');
      showToast('BIP21 payment link and QR generated');
    } catch (error) {
      ctx.log(`Payment link failed: ${error.message}`, 'error');
      showToast(error.message, true);
    }
  });

  $('#resolveAttestSubject').addEventListener('click', async () => {
    const npub = $('#attestSubject').value.trim();
    if (!npub) {
      showToast('Enter the subject npub first', true);
      return;
    }
    try {
      parseNostrPublicKey(npub);
      const discovery = await discoverIdentity(state.relays, npub, { maxWaitMs: 6500 });
      const candidate = discovery.candidates.find((item) => item.result.ok);
      if (!candidate) {
        showToast('No verified identity found for that npub', true);
        return;
      }
      $('#attestSubjectAddress').value = candidate.result.identity.bchAddress;
      $('#attestSubjectResolved').textContent = candidate.result.identity.bchAddress;
      showToast('Subject address resolved from the signed identity');
    } catch (error) {
      showToast(error.message, true);
    }
  });

  function renderAttestation(verified) {
    const output = $('#attestationOutput');
    output.classList.remove('is-hidden');
    const attestation = verified.attestation;
    $('#attestationTitle').textContent = verified.ok ? 'Attestation signed and verified' : 'Attestation verification failed';
    const badge = $('#attestationValid');
    badge.textContent = verified.ok ? '✓ verified' : '✗ invalid';
    badge.className = `badge ${verified.ok ? 'badge-valid' : 'badge-invalid'}`;
    $('#attestationSummary').innerHTML = summaryHtml([
      { label: 'Schema', value: attestation?.schema || $('#attestSchema').value },
      { label: 'Claim', value: attestation?.claim || $('#attestClaim').value },
      { label: 'Issuer', value: attestation?.issuerNpub || state.activeIdentity?.result?.identity?.npub },
      { label: 'Subject', value: attestation?.subjectNpub || $('#attestSubject').value },
      { label: 'Subject address', value: attestation?.subjectBchAddress || $('#attestSubjectAddress').value },
      { label: 'Created', value: attestation?.createdAtIso || new Date().toISOString() },
    ]);
    $('#attestationChecks').innerHTML = checksHtml(verified.checks);
    $('#publishAttestation').disabled = !verified.ok;
    $('#attestationPublishResults').innerHTML = '';
    output.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }

  $('#createAttestation').addEventListener('click', () => {
    const active = state.activeIdentity;
    if (!active?.result?.ok) {
      showToast('Select a verified identity to act as issuer', true);
      return;
    }
    if (!state.bch || !state.nostr
      || state.bch.publicKeyHex !== active.result.identity.bchPublicKey
      || state.nostr.publicKey !== active.result.identity.nostrPublicKey) {
      showToast('You do not hold the issuer keys in this browser', true);
      return;
    }
    try {
      const subjectNostrPublicKey = parseNostrPublicKey($('#attestSubject').value);
      const subjectAddress = parseCashAddress($('#attestSubjectAddress').value);
      if (subjectAddress.error) throw new Error(subjectAddress.error);
      const created = createAttestation({
        issuerIdentityEvent: active.event,
        issuerBchKey: state.bch,
        issuerNostrKey: state.nostr,
        subjectNostrPublicKey,
        subjectBchAddress: subjectAddress.address,
        schema: $('#attestSchema').value,
        claim: $('#attestClaim').value,
      });
      attestationEvent = created.event;
      const verified = verifyAttestation({
        event: created.event,
        issuerIdentityResult: active.result,
        expectedSubject: { nostrPublicKey: subjectNostrPublicKey, bchAddress: subjectAddress.address },
      });
      renderAttestation(verified);
      ctx.log(`Created ${created.attestation.schema} attestation ${shorten(created.event.id)}`, verified.ok ? 'ok' : 'error');
      showToast(verified.ok ? 'Attestation signed and verified' : 'Attestation invalid', !verified.ok);
    } catch (error) {
      ctx.log(`Attestation failed: ${error.message}`, 'error');
      showToast(error.message, true);
    }
  });

  $('#publishAttestation').addEventListener('click', async () => {
    if (!attestationEvent) return;
    const button = $('#publishAttestation');
    button.disabled = true;
    button.textContent = 'Publishing…';
    try {
      const result = await publishEvent(attestationEvent, state.relays, { timeoutMs: 10000 });
      $('#attestationPublishResults').innerHTML = result.results.map((relay) => `
        <div class="relay-row ${relay.ok ? 'ok' : 'bad'}">
          <code>${esc(relay.relay)}</code>
          <span class="relay-state">${relay.ok ? 'accepted' : 'failed'} · ${esc(shorten(relay.message, 40, 10))}</span>
        </div>`).join('');
      ctx.log(`Attestation publish: ${result.accepted}/${result.total} relays accepted`, result.accepted ? 'ok' : 'error');
      showToast(result.accepted ? `Attestation published to ${result.accepted} relay(s)` : 'No relay accepted', !result.accepted);
    } catch (error) {
      ctx.log(`Attestation publish failed: ${error.message}`, 'error');
      showToast(error.message, true);
    } finally {
      button.textContent = 'Publish attestation';
      button.disabled = false;
    }
  });

  $('#copyAttestation').addEventListener('click', () => {
    if (attestationEvent) copyText(JSON.stringify(attestationEvent, null, 2));
  });

  ctx.pay = {
    resolve: resolvePay,
    setQuery(value) {
      $('#payQuery').value = value;
    },
  };

  renderPayIdentity(null);
  if (state.bch) {
    // Convenience: prefill the active identity when it is local.
    if (state.identityResult?.ok) {
      $('#attestSubject').value = state.identityResult.identity.npub;
      $('#attestSubjectAddress').value = state.identityResult.identity.bchAddress;
    }
  }
}
