/** BIP21 payment links derived from a verified identity (stretch goal). */
import { parseCashAddress } from './bch.js';

export function bchToSats(amountBch) {
  const value = String(amountBch ?? '').trim();
  if (!/^(?:0|[1-9][0-9]*)(?:\.[0-9]{1,8})?$/.test(value)) {
    throw new Error('Amount must be a positive BCH decimal with at most 8 places');
  }
  const [whole, fraction = ''] = value.split('.');
  const sats = BigInt(whole) * 100000000n + BigInt(fraction.padEnd(8, '0'));
  if (sats <= 0n) throw new Error('Amount must be greater than zero');
  if (sats > 2100000000000000n) throw new Error('Amount exceeds the BCH supply');
  return Number(sats);
}

export function satsToBch(sats) {
  const value = BigInt(sats);
  if (value < 0n) throw new Error('Sats cannot be negative');
  const whole = value / 100000000n;
  const fraction = value % 100000000n;
  return fraction === 0n
    ? whole.toString()
    : `${whole}.${fraction.toString().padStart(8, '0').replace(/0+$/, '')}`;
}

/**
 * Build a BIP21 URI. The address is canonicalised first so a scanned QR code
 * cannot silently use a different network spelling.
 */
export function buildPaymentUri({ address, amountBch, label, message } = {}) {
  const parsed = parseCashAddress(address);
  if (parsed.error) throw new Error(parsed.error);
  const params = [];
  let amountSats = null;
  if (amountBch !== undefined && amountBch !== null && String(amountBch).trim() !== '') {
    amountSats = bchToSats(amountBch);
    params.push(`amount=${satsToBch(amountSats)}`);
  }
  if (label) params.push(`label=${encodeURIComponent(String(label).slice(0, 100))}`);
  if (message) params.push(`message=${encodeURIComponent(String(message).slice(0, 280))}`);
  const uri = `bitcoincash:${parsed.address.replace(/^bitcoincash:/, '')}${params.length ? `?${params.join('&')}` : ''}`;
  return {
    uri,
    address: parsed.address,
    network: parsed.network,
    amountSats,
    amountBch: amountSats === null ? null : satsToBch(amountSats),
  };
}

export function parsePaymentUri(uri) {
  const value = String(uri || '').trim();
  if (!value.toLowerCase().startsWith('bitcoincash:')) {
    throw new Error('Only bitcoincash: BIP21 URIs are supported');
  }
  const [addressPart, queryPart] = value.slice('bitcoincash:'.length).split('?');
  const parsed = parseCashAddress(addressPart);
  if (parsed.error) throw new Error(parsed.error);
  const params = new URLSearchParams(queryPart || '');
  return {
    address: parsed.address,
    network: parsed.network,
    amountBch: params.get('amount'),
    label: params.get('label'),
    message: params.get('message'),
  };
}
