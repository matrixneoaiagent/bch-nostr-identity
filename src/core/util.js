/** Small, dependency-free helpers shared by the browser app, CLI and tests. */

export const nowSeconds = () => Math.floor(Date.now() / 1000);

/** Unix seconds -> canonical ISO string (millisecond precision is not used). */
export const isoFromSeconds = (seconds) => new Date(seconds * 1000).toISOString();

/** Parse an ISO date, rejecting values that are not exactly second-aligned. */
export function secondsFromIso(iso) {
  if (typeof iso !== 'string') return null;
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return null;
  if (ms % 1000 !== 0) return null;
  return Math.floor(ms / 1000);
}

/** A single line of user text: no control characters, no HTML interpretation. */
export function cleanText(value, maxLength) {
  if (value === undefined || value === null) return undefined;
  const text = String(value).replace(/[\u0000-\u001f\u007f]/g, ' ').trim();
  if (!text) return undefined;
  return text.slice(0, maxLength);
}

export function isHex(value, bytes) {
  if (typeof value !== 'string') return false;
  if (bytes !== undefined && value.length !== bytes * 2) return false;
  return /^[0-9a-fA-F]*$/.test(value) && value.length % 2 === 0;
}

export function randomHex(bytes = 32) {
  const data = new Uint8Array(bytes);
  globalThis.crypto.getRandomValues(data);
  return [...data].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export function bytesToHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export function hexToBytes(hex) {
  if (!isHex(hex)) throw new Error('Invalid hex string');
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToBase64(bytes) {
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

export function base64ToBytes(value) {
  if (typeof value !== 'string') throw new Error('Expected base64 string');
  const binary = atob(value);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

/** UTF-8 encode without relying on Buffer (browser + Node). */
export function utf8(text) {
  return new TextEncoder().encode(text);
}

export function short(value, head = 10, tail = 6) {
  if (typeof value !== 'string') return '';
  if (value.length <= head + tail + 1) return value;
  return `${value.slice(0, head)}…${value.slice(-tail)}`;
}

export function unixNowIso() {
  return isoFromSeconds(nowSeconds());
}

/** Deterministic JSON: object key order as inserted (callers build stable docs). */
export function stableJson(value) {
  return JSON.stringify(value);
}

export function safeJsonParse(text) {
  try {
    return { value: JSON.parse(text), error: null };
  } catch (error) {
    return { value: null, error: error instanceof Error ? error.message : String(error) };
  }
}

export function clamp(value, min, max) {
  return Math.min(max, Math.max(min, value));
}

export function withTimeout(promise, ms, message = 'Timed out') {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(message)), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}
