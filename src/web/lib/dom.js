/** Tiny DOM helpers; no framework, no inline event handlers. */

export const $ = (selector, root = document) => root.querySelector(selector);
export const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

export function esc(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function shorten(value, head = 12, tail = 8) {
  const text = String(value ?? '');
  if (text.length <= head + tail + 1) return text;
  return `${text.slice(0, head)}…${text.slice(-tail)}`;
}

export function checksHtml(checks) {
  return (checks || []).map((check) => `
    <div class="check ${check.ok ? 'ok' : 'bad'}">
      <span class="mark">${check.ok ? '✓' : '✗'}</span>
      <span>
        <span class="check-label">${esc(check.label)}</span>
        ${check.detail ? `<span class="check-detail">${esc(check.detail)}</span>` : ''}
      </span>
    </div>`).join('');
}

export function summaryHtml(rows) {
  return rows
    .filter((row) => row && row.value !== undefined && row.value !== null && row.value !== '')
    .map((row) => `<div class="kv"><span>${esc(row.label)}</span><code>${esc(row.value)}</code></div>`)
    .join('');
}

export function showToast(message, isError = false) {
  const toast = $('#toast');
  if (!toast) return;
  toast.textContent = message;
  toast.classList.toggle('error', isError);
  toast.classList.add('is-visible');
  clearTimeout(showToast.timer);
  showToast.timer = setTimeout(() => toast.classList.remove('is-visible'), 3200);
}

export async function copyText(text, successMessage = 'Copied to clipboard') {
  try {
    await navigator.clipboard.writeText(String(text));
    showToast(successMessage);
    return true;
  } catch {
    const area = document.createElement('textarea');
    area.value = String(text);
    area.style.position = 'fixed';
    area.style.opacity = '0';
    document.body.appendChild(area);
    area.select();
    const ok = document.execCommand('copy');
    area.remove();
    showToast(ok ? successMessage : 'Copy failed — select the text manually', !ok);
    return ok;
  }
}

export function downloadFile(filename, content, type = 'application/json') {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function setText(selector, text) {
  const element = $(selector);
  if (element) element.textContent = text;
}

export function setHtml(selector, html) {
  const element = $(selector);
  if (element) element.innerHTML = html;
}

export function formatTime(timestamp) {
  try {
    return new Date(timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  } catch {
    return '';
  }
}
