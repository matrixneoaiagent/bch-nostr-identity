# BCH × Nostr Identity

A working, backend-free proof of concept that cryptographically binds a **Bitcoin Cash wallet key** to a **Nostr key** — and lets anyone verify the link from public relay data or a pasted event.

Built for the **BCH Blaze 2026 “Decentralized Identity” bounty** sponsored by [Paytaca](https://www.paytaca.com). **Submitted to BCH BLAZE 2026 as build 57097 (Decentralised Identity bounty #1385); live demo: https://matrixneoaiagent.github.io/bch-nostr-identity/.** See [docs/SUBMISSION.md](docs/SUBMISSION.md) for the paste-ready BUIDL and [docs/SUBMISSION_NOTES.md](docs/SUBMISSION_NOTES.md) for the handoff notes.

![Identity proof](evidence/01-identity-proof.png)

## The idea in one paragraph

The user generates two independent keys locally: a BCH secp256k1 key (P2PKH CashAddr) and a Nostr BIP-340 key. The BCH key signs a canonical binding statement that commits to **both public keys, the BCH address, the network and a timestamp**. That signed statement is embedded in a NIP-78 Nostr event, which is then signed by the Nostr key and published to relays. A verifier recomputes the event ID, checks the Nostr signature, checks the BCH signature, re-derives the BCH address from the public key, and confirms the keys are distinct. No server, account, registrar, custodian or proprietary database is involved. Authentication is a fresh challenge signed by both keys, with a single-use nonce.

## What works

| Capability | Status | Where |
|---|---|---|
| Two independent keys generated/imported in the browser | ✅ | `src/web/views/identity.js` |
| BCH signed-message proof + Nostr Schnorr event signature | ✅ | `src/core/binding.js`, `src/core/bch.js` |
| Explicit rejection of identical BCH/Nostr key material | ✅ | `verifyIdentityEvent` → `key_separation` |
| Publish/discover via public Nostr relays | ✅ | `src/core/nostr.js` |
| Full independent browser/CLI verification checklist | ✅ | `src/web/views/verify.js`, `src/cli/verify.mjs` |
| Challenge–response login with both keys, single-use nonce | ✅ | `src/core/auth.js`, `src/web/views/auth.js` |
| Identity-resolved BCH payment links (BIP21 + QR) | ✅ stretch | `src/core/payment.js`, `src/web/views/pay.js` |
| Signed third-party attestations | ✅ stretch | `src/core/attestation.js` |
| Reusable core library + protocol/verification spec | ✅ stretch | `src/core/`, `docs/VERIFICATION.md` |
| Key rotation/recovery, revocation, selective disclosure, CashTokens commitments | ❌ not implemented | discussed in [docs/LIMITATIONS.md](docs/LIMITATIONS.md) |

### Demo identity (public test data, throwaway keys)

- **npub:** `npub1sqtll80287sc7d78lax3x474v3ywk02rwgl5wjx2wmsx6rkucl9s0er9zr`
- **BCH address:** `bitcoincash:qp4ysq9s2ljclr4tpzzwserqndl0hu2xxvfc2tmasn`
- **Event ID:** `516cc72586c6649d9ceadc3647054da38defa6ef6971fd1d578128527ca4eec2`
- Published on 13 Nov 2026. `relay.primal.net` accepted it and served it on re-checks; `relay.damus.io` was intermittent (accepted a duplicate on one run, timed out on others); `nos.lol` timed out and does not serve it. The private keys are **not** in this repository (they live only in `/tmp/opencode/identity_poc_private/` on the build machine and were never used for funds).

## Quick start

Requirements: Node.js 20+ and a modern browser. No backend, database, API key or CDN is used at runtime.

```bash
npm install
npm run build
npm run serve
# open http://127.0.0.1:8080
```

`npm start` builds and serves in one step. The app is a static bundle in `dist/`; any static host works.

### 60-second demo

1. Open the app → **Identity** → **Generate both keys**.
2. Optionally enter a display name → **Create signed identity**.
3. Inspect the 20 green checks → **Publish to relays** (default public relays are configured in the sidebar; add `ws://127.0.0.1:7799` for the local relay).
4. **Discover** → **My npub** → open the result → **Verify details**.
5. **Authenticate** → **Generate challenge** → **Sign challenge with active identity** → **Send to verifier** → **Verify login**. Click **Verify login** again to see the replay rejection.
6. **Pay & attest** → resolve a second identity → generate a BIP21 QR, or issue a signed membership attestation.

For a second identity without a second machine, open a private window (separate `localStorage`) and repeat step 1–3. The local relay at `ws://127.0.0.1:7799` makes both discover each other offline.

## CLI verifier

Works offline on an event file, or discovers from relays:

```bash
# Verify the signed public demo event (no network)
node src/cli/verify.mjs --event fixtures/demo-event.json

# Discover + verify by Nostr key, BCH address or event ID
node src/cli/verify.mjs --npub npub1sqtll80287sc7d78lax3x474v3ywk02rwgl5wjx2wmsx6rkucl9s0er9zr
node src/cli/verify.mjs --address bitcoincash:qp4ysq9s2ljclr4tpzzwserqndl0hu2xxvfc2tmasn
node src/cli/verify.mjs --id 516cc72586c6649d9ceadc3647054da38defa6ef6971fd1d578128527ca4eec2

# Machine-readable / custom relays
node src/cli/verify.mjs --address bitcoincash:q… --relay wss://relay.primal.net --json
```

Exit status is `0` for a valid identity, `1` for invalid/not found, `2` for usage and `3` for an internal error.

Example output:

```text
✓ VALID  BCH x Nostr identity
  identity   bchnostr:v1:516cc72586c6649d9ceadc3647054da38defa6ef6971fd1d578128527ca4eec2
  Nostr      npub1sqtll80287sc7d78lax3x474v3ywk02rwgl5wjx2wmsx6rkucl9s0er9zr
  BCH        bitcoincash:qp4ysq9s2ljclr4tpzzwserqndl0hu2xxvfc2tmasn
  event      516cc72586c6649d9ceadc3647054da38defa6ef6971fd1d578128527ca4eec2
  ✓ Nostr event ID matches SHA-256 commitment
  ✓ Nostr Schnorr signature verifies
  ✓ Binding message is canonical
  ✓ BCH ECDSA signature verifies over binding message
  ✓ P2PKH address is derived from the BCH public key
  ✓ BCH and Nostr keys are distinct
  …
```

## Tests and evidence

```bash
npm test              # 26 deterministic library/relay/CLI tests, local relay only
npm run test:browser  # 23 Playwright checks + all screenshots in evidence/
npm run test:public   # optional live relay publish + rediscovery (network required)
npm run test:browser:public  # optional UI discovery over public relays
npm run relay         # local NIP-01 relay on ws://127.0.0.1:7799
```

Latest results in this workspace:

- `evidence/e2e-report.json` — 26/26 passed.
- `evidence/browser-report.json` — 23/23 passed, no console/page errors.
- `evidence/public-relay-report.json` — published to `relay.damus.io` and `relay.primal.net`; discovered and verified by **npub** and by **BCH address**.
- `evidence/public-browser-report.json` — the actual browser UI discovered and verified the public demo event by npub and address (20 checks, no console errors).
- `evidence/public-discovery-by-npub.log`, `evidence/public-discovery-by-address.log`, `evidence/public-discovery-by-id.log`.
- Screenshots: `evidence/01-identity-proof.png` … `evidence/09-public-verification.png`.

The browser test uses a local relay so it is deterministic. It needs a Chromium binary; set `CHROME_PATH` or install Chromium. `playwright-core` does not download a browser. The public-relay test is separate and can fail if relays time out — relay availability is an external dependency, not part of the cryptographic proof.

## Screenshots

| | |
|---|---|
| ![Create + verify](evidence/01-identity-proof.png) | ![Discover](evidence/02-discover.png) |
| ![Challenge-response login](evidence/04-auth-success.png) | ![Pay and attest](evidence/06-pay-and-attest.png) |
| ![Public relay discovery](evidence/08-public-discovery.png) | ![Public relay verification](evidence/09-public-verification.png) |

## Documentation

- [Architecture](docs/ARCHITECTURE.md) — protocol, data model, design decisions, interoperability.
- [Verification specification](docs/VERIFICATION.md) — normative algorithm, discovery filters, auth, attestations, test vector.
- [Security notes](docs/SECURITY.md) — threat model, key handling, replay, privacy, limitations.
- [Limitations](docs/LIMITATIONS.md) — honest implemented vs not-implemented scope.
- [Demo script](docs/DEMO.md) — a timed 5–7 minute live/video walkthrough.
- [Submission notes](docs/SUBMISSION_NOTES.md) — evidence, requirement mapping, DoraHacks next steps.

## How verification works (short version)

The full normative description is in [docs/VERIFICATION.md](docs/VERIFICATION.md).

1. Event must be kind `30078` with `d = bch-identity`; content is bounded JSON.
2. Recompute `sha256(JSON.stringify([0, pubkey, created_at, kind, tags, content]))`; it must equal `event.id`.
3. Verify the BIP-340 Schnorr signature against `event.pubkey`.
4. Parse the document; `doc.nostrPublicKey` must equal `event.pubkey`.
5. Rebuild the canonical binding message from the document fields; it must equal `doc.bindingMessage` exactly.
6. Verify the BCH ECDSA (DER, low-S) signature over `hash256(0x18 || "Bitcoin Signed Message:\n" || varint(len) || message)` using `doc.bchPublicKey`.
7. Re-derive the P2PKH CashAddr from `doc.bchPublicKey`; it must equal `doc.bchAddress` and the declared network.
8. The BCH public key and Nostr x-only key must not share the same underlying scalar (same-key attack rejected).
9. Discovery tags `b`, `bch` and `bch-pubkey` must mirror the signed document. `b` is the single-letter tag used for relay filters; NIP-01 only requires single-letter tags to be indexed.
10. A NIP-40 `expiration` tag, if present, must not be in the past.

No step contacts a central authority. Steps 1–9 need only the event JSON.

## Repository layout

```text
src/core/            reusable library source (BCH, binding, Nostr, auth, attestations, BIP21)
src/web/             static browser app (no framework, CSP, no inline scripts)
src/cli/             create-demo, publish, independent verifier
test/                local NIP-01 relay, E2E, browser E2E, static server, public relay test
fixtures/            public signed demo event (no secrets)
evidence/            test reports, logs and screenshots
docs/                architecture, verification spec, security, limitations, demo, submission notes
scripts/build.mjs    esbuild bundle + static asset copy
dist/                built static app + dist/lib/bch-nostr-identity.mjs reusable ESM bundle
```

## Using the core library

`src/core/index.js` is the reusable ESM API; `npm run build:lib` emits a bundled `dist/lib/bch-nostr-identity.mjs` with dependencies left external. Any BCH wallet or Nostr client can verify an event:

```js
import { verifyIdentityEvent } from './dist/lib/bch-nostr-identity.mjs';

const result = verifyIdentityEvent(event);
if (!result.ok) console.error(result.errors);
else console.log(result.identity.npub, result.identity.bchAddress);
```

Relay helpers additionally need a global `WebSocket` and the `nostr-tools`/`@bitauth/libauth` packages installed by the consuming app. The CLI is a reference integration; the library returns structured checklists rather than booleans so applications can explain failures.

## Security warning

This is a **demonstration**, not an audited wallet. Keys are stored unencrypted in browser `localStorage` for demo convenience. Do not use it with real funds. The public demo key is a throwaway. See [docs/SECURITY.md](docs/SECURITY.md) and [docs/LIMITATIONS.md](docs/LIMITATIONS.md).

## License

MIT. See [LICENSE](LICENSE).
