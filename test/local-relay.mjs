#!/usr/bin/env node
/**
 * Minimal NIP-01 relay for offline tests and demos.
 *
 * Supports REQ/EVENT/CLOSE, tag filters, EOSE, OK, replaceable kind 30078 and
 * an HTTP health endpoint. It is intentionally small and NOT hardened for
 * public deployment.
 *
 *   node test/local-relay.mjs --port 7799
 */
import { createServer } from 'node:http';
import process from 'node:process';
import { WebSocketServer } from 'ws';
import { verifyEvent } from 'nostr-tools/pure';

const MAX_EVENT_BYTES = 64 * 1024;
const MAX_FILTERS = 20;

function tagFilterMatches(event, key, values) {
  if (!key.startsWith('#')) return false;
  const name = key.slice(1);
  const eventValues = (event.tags || [])
    .filter((tag) => Array.isArray(tag) && tag[0] === name && typeof tag[1] === 'string')
    .map((tag) => tag[1]);
  return eventValues.some((value) => values.includes(value));
}

function matchesFilter(event, filter) {
  if (!filter || typeof filter !== 'object') return false;
  if (Array.isArray(filter.ids) && !filter.ids.includes(event.id)) return false;
  if (Array.isArray(filter.authors) && !filter.authors.includes(event.pubkey)) return false;
  if (Array.isArray(filter.kinds) && !filter.kinds.includes(event.kind)) return false;
  if (typeof filter.since === 'number' && event.created_at < filter.since) return false;
  if (typeof filter.until === 'number' && event.created_at > filter.until) return false;
  for (const [key, values] of Object.entries(filter)) {
    if (key.startsWith('#') && Array.isArray(values) && values.length > 0) {
      if (!tagFilterMatches(event, key, values)) return false;
    }
  }
  return true;
}

function isReplaceable(event) {
  return event.kind === 30078 || (event.kind >= 30000 && event.kind < 40000);
}

function replaceableKey(event) {
  const d = (event.tags || []).find((tag) => tag[0] === 'd')?.[1] || '';
  return `${event.pubkey}:${event.kind}:${d}`;
}

export async function startRelay({ port = 7799, host = '127.0.0.1', quiet = false } = {}) {
  const events = [];
  const byId = new Map();
  const replaceable = new Map();
  const log = (...args) => { if (!quiet) console.log(...args); };
  let actualPort = port;

  const http = createServer((request, response) => {
    if (request.url === '/' || request.url === '/health') {
      response.writeHead(200, { 'content-type': 'application/json' });
      response.end(JSON.stringify({
        ok: true,
        relay: `ws://${host}:${actualPort}`,
        events: events.length,
        supported_nips: [1, 40, 78],
      }));
      return;
    }
    response.writeHead(404).end('not found');
  });

  const wss = new WebSocketServer({ server: http, maxPayload: MAX_EVENT_BYTES });

  wss.on('connection', (socket) => {
    log(`[relay] client connected (${wss.clients.size} open)`);
    socket.on('message', (raw) => {
      let message;
      try {
        message = JSON.parse(raw.toString());
      } catch {
        socket.send(JSON.stringify(['NOTICE', 'invalid JSON']));
        return;
      }
      if (!Array.isArray(message) || typeof message[0] !== 'string') return;
      const [type, ...rest] = message;
      if (type === 'EVENT') {
        const event = rest[0];
        const sendOk = (ok, reason = '') => {
          if (socket.readyState === 1) socket.send(JSON.stringify(['OK', event?.id || '', ok, reason]));
        };
        if (!event || typeof event !== 'object') return sendOk(false, 'invalid: missing event');
        if (raw.length > MAX_EVENT_BYTES) return sendOk(false, 'invalid: event too large');
        if (typeof event.created_at !== 'number' || typeof event.content !== 'string'
          || !Array.isArray(event.tags) || typeof event.kind !== 'number') {
          return sendOk(false, 'invalid: malformed event');
        }
        if (!verifyEvent(event)) return sendOk(false, 'invalid: bad signature or id');
        if (byId.has(event.id)) return sendOk(true, 'duplicate: already stored');
        if (isReplaceable(event)) {
          const key = replaceableKey(event);
          const existingId = replaceable.get(key);
          const existing = existingId ? byId.get(existingId) : null;
          if (existing && existing.created_at > event.created_at) {
            return sendOk(true, 'duplicate: newer replaceable event exists');
          }
          if (existingId) {
            byId.delete(existingId);
            const index = events.findIndex((candidate) => candidate.id === existingId);
            if (index !== -1) events.splice(index, 1);
          }
          replaceable.set(key, event.id);
        }
        events.push(event);
        byId.set(event.id, event);
        sendOk(true, '');
        log(`[relay] stored ${event.kind}:${event.id.slice(0, 12)}… (${events.length} total)`);
        return;
      }
      if (type === 'REQ') {
        const subId = String(rest[0] || '').slice(0, 64);
        const filters = Array.isArray(rest[1]) ? rest[1] : rest.slice(1);
        if (!subId || filters.length === 0 || filters.length > MAX_FILTERS) {
          socket.send(JSON.stringify(['CLOSED', subId, 'invalid: bad filters']));
          return;
        }
        const ids = new Set();
        const matched = [];
        for (const filter of filters) {
          for (const event of events) {
            if (matchesFilter(event, filter) && !ids.has(event.id)) {
              ids.add(event.id);
              matched.push(event);
            }
          }
        }
        matched.sort((a, b) => b.created_at - a.created_at);
        const limit = Math.max(...filters.map((filter) => Number(filter.limit) || 500));
        for (const event of matched.slice(0, limit)) {
          if (socket.readyState === 1) socket.send(JSON.stringify(['EVENT', subId, event]));
        }
        if (socket.readyState === 1) socket.send(JSON.stringify(['EOSE', subId]));
        log(`[relay] REQ ${subId}: ${Math.min(matched.length, limit)} event(s)`);
        return;
      }
      if (type === 'CLOSE') {
        log(`[relay] CLOSE ${rest[0]}`);
        return;
      }
      if (type === 'AUTH') {
        socket.send(JSON.stringify(['NOTICE', 'auth not required']));
      }
    });
    socket.on('close', () => log(`[relay] client disconnected (${wss.clients.size} open)`));
    socket.on('error', () => {});
  });

  await new Promise((resolvePromise, reject) => {
    http.once('error', reject);
    http.listen(port, host, () => {
      http.off('error', reject);
      resolvePromise();
    });
  });
  actualPort = http.address().port;
  const url = `ws://${host}:${actualPort}`;
  log(`[relay] listening on ${url} (http health at http://${host}:${actualPort}/health)`);
  return {
    url,
    port: actualPort,
    events,
    async close() {
      for (const client of wss.clients) client.terminate();
      await new Promise((resolvePromise) => wss.close(resolvePromise));
      await new Promise((resolvePromise) => http.close(resolvePromise));
    },
  };
}

const isMain = process.argv[1] && import.meta.url === `file://${process.argv[1]}`;
if (isMain) {
  const portArg = process.argv.indexOf('--port');
  const port = portArg !== -1 ? Number(process.argv[portArg + 1]) : 7799;
  startRelay({ port }).catch((error) => {
    console.error(error);
    process.exit(1);
  });
}
