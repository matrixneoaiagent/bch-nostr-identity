# Submission notes (pre-kickoff)

**Status: NOT submitted. No public repository has been created. No DoraHacks BUIDL has been created.** This document is the handoff from the build subagent to the parent session. It records what exists, what was tested, and the remaining steps after the 14 Nov 2026 kickoff.

## 1. What is ready

- Static browser app (no backend) with identity creation, binding, publish, discovery, verification, authentication, BIP21 payments and attestations.
- Reusable ESM core library (`src/core/`).
- Independent CLI verifier with offline and relay-discovery modes.
- Written architecture, normative verification spec, security notes, limitations, README and demo script.
- Deterministic test suite (26 tests) with a local NIP-01 relay.
- Browser E2E suite (23 checks) with screenshots in `evidence/` and zero console/page errors.
- Live public-relay evidence: event published and rediscovered by npub and by BCH address.
- Public demo identity (throwaway keys; private keys outside the repo).

## 2. Evidence summary

| Evidence | Result |
|---|---|
| `evidence/e2e-report.json` | 26/26 passed |
| `evidence/browser-report.json` | 23/23 passed, no console errors |
| `evidence/public-relay-report.json` | Published; discovered + verified by npub and address |
| `evidence/public-relay-publish.json` | Per-relay publish results |
| `evidence/public-relay-per-relay.log` | Per-relay query for the demo event ID (13 Nov 2026: primal only) |
| `evidence/public-discovery-by-npub.log` | CLI discovery over public relays, exit 0 |
| `evidence/public-discovery-by-address.log` | CLI discovery by `#b`, exit 0 |
| `evidence/public-discovery-by-id.log` | CLI discovery by event ID, exit 0 |
| `evidence/public-browser-report.json` | Browser UI discovery by npub + address; 20 checks |
| `evidence/01-identity-proof.png` | Create + 20 checks |
| `evidence/02-discover.png` | Discovery by npub |
| `evidence/03-verify.png` | Full verification checklist |
| `evidence/04-auth-success.png` | Dual-key login |
| `evidence/05-auth-replay.png` | Replay rejected |
| `evidence/06-pay-and-attest.png` | BIP21 QR + signed attestation |
| `evidence/07-tamper-rejected.png` | Tampered event rejected |
| `evidence/08-public-discovery.png` | Real public-relay discovery in the browser |
| `evidence/09-public-verification.png` | Public event verified in the browser (20 checks) |

Public demo identity:

```text
npub:   npub1sqtll80287sc7d78lax3x474v3ywk02rwgl5wjx2wmsx6rkucl9s0er9zr
BCH:    bitcoincash:qp4ysq9s2ljclr4tpzzwserqndl0hu2xxvfc2tmasn
event:  516cc72586c6649d9ceadc3647054da38defa6ef6971fd1d578128527ca4eec2
```

## 3. Requirement mapping (for the bounty form)

| Bounty requirement | PoC evidence |
|---|---|
| **1. Identity creation and management with user-held keys; BCH wallet + Nostr pubkey; no centralized provider/custodian** | Browser generates separate keys, imports WIF/nsec, exports, stores locally; static app; no backend. `src/web/views/identity.js`, `src/core/bch.js`, `src/core/nostr.js`. |
| **2. Cryptographic binding; proofs of both; no private key exposure; no identical keys** | BCH ECDSA over canonical binding statement + Nostr BIP-340 event signature; verifier rejects same-key reuse; private keys never sent. `src/core/binding.js`, `docs/VERIFICATION.md`. Tests include same-key and tamper cases. |
| **3. Decentralized discovery via Nostr or other** | NIP-78 kind 30078, `d=bch-identity`, `#b`/`#d` filters, npub/address/event lookup; public relay test. `src/core/nostr.js`, `test/public-relay.mjs`. |
| **4. Independent verification and authentication** | 20-check browser/CLI verifier; dual-key challenge-response with domain binding, TTL and single-use nonce; replay rejection. `src/core/auth.js`, `src/cli/verify.mjs`. |
| **5. Working demo and documentation** | Static app + screenshots + demo script; README, architecture, verification spec, security, limitations. `docs/`, `evidence/`. |
| **Stretch: identity-based payments** | BIP21 link + QR resolved from verified identity. `src/core/payment.js`, Pay tab. |
| **Stretch: attestations/credentials** | Signed issuer claims with subject binding, BCH proof and Nostr event; basic verification. `src/core/attestation.js`, Pay & attest tab. |
| **Stretch: reusable library/API** | `src/core/` ESM library, structured result objects, CLI and protocol spec. Not published to npm. |
| **Stretch: reputation** | Attestation primitive only; no score/aggregation. Be explicit in the submission. |
| **Stretch: key rotation/recovery** | Not implemented; limitations section explains the gap and design. Do not claim it. |
| **Stretch: privacy** | Minimal PII and optional profile only; no selective disclosure. Do not claim it. |
| **Stretch: BCH commitments/CashTokens** | Not implemented; limitations explains trade-off. Do not claim it. |

## 4. Exact commands used / to reproduce

Environment used for this build: Linux, Node v24.19.0, Chromium 151 (Playwright cache), npm from a Nix store path. Public users should use a normal Node 20+ install.

```bash
cd /tmp/opencode/identity_poc
npm install
npm run build
npm test                 # 26/26
npm run test:browser     # 23/23 + screenshots
npm run test:browser:public  # public relay UI discovery
npm run test:public      # live relays; may vary with relay availability
npm run serve            # http://127.0.0.1:8080
node src/cli/verify.mjs --event fixtures/demo-event.json
node src/cli/verify.mjs --npub npub1sqtll80287sc7d78lax3x474v3ywk02rwgl5wjx2wmsx6rkucl9s0er9zr
node src/cli/verify.mjs --address bitcoincash:qp4ysq9s2ljclr4tpzzwserqndl0hu2xxvfc2tmasn
```

Notes:

- `npm run test:browser` uses `CHROME_PATH` if set; default is the Playwright Chromium path on this machine.
- The local relay starts on an ephemeral port in tests; `npm run relay` uses `ws://127.0.0.1:7799`.
- `npm run test:public` publishes the existing demo event again (relays may report duplicate), then queries by npub and address with retries.

## 5. Repository hygiene before publishing

- [x] `node_modules/` ignored; no `node_modules` in the source tree for the repo.
- [x] No private keys, seed phrases, nsec/WIF, passwords or API keys in the project. Demo private keys are in `/tmp/opencode/identity_poc_private/` (outside the project).
- [x] `.gitignore` covers `node_modules/`, `.DS_Store`, tarballs, npm logs, and defensive private-key patterns.
- [x] `fixtures/demo-event.json` contains only the public signed event.
- [x] `evidence/` contains only public keys/addresses, signed events, logs and screenshots.
- [x] `git init` + first commit done locally; 72 tracked files, working tree clean. No remote, no push.
- [x] Fresh-clone check: `git clone` → `npm ci` → `npm test` → `npm run build` passes.
- [x] Paste-ready BUIDL, two-minute shot list and user-only checklist in `docs/SUBMISSION.md`.
- [ ] Decide whether to commit `dist/` (currently built) or build in CI/GitHub Pages. Committing it makes the demo one-click; a Pages workflow is cleaner.
- [ ] Add repository URL to README once created.
- [ ] Optional: add a `CITATION.cff`, `CONTRIBUTING.md`, issue templates.
- [ ] Optional: pin GitHub Actions with commit SHAs; add `npm audit`/Dependabot.
- [ ] Optional: minify the bundle (`esbuild --minify`) if size matters; keep source maps out of the public repo if not needed.

Suggested repo name: `bch-nostr-identity` or `bchnostr-id`.
Suggested description: “Self-sovereign identity PoC: cryptographically bind a Bitcoin Cash wallet key to a Nostr key, publish via NIP-78, verify offline, and log in with dual-key challenge-response.”
Suggested topics: `bitcoin-cash`, `bch`, `nostr`, `decentralized-identity`, `self-sovereign-identity`, `nip78`, `bip340`, `paytaca`.

## 6. DoraHacks BUIDL + bounty submission (after kickoff)

Do not do this before the 14 Nov kickoff or before the public repo exists.

1. **Create the public GitHub repository** from this scratch tree (exclude `node_modules`, private key directory). Push `main`.
2. **Enable GitHub Pages** (or another static host) from `dist/` or a build workflow. Verify the app loads over HTTPS and can connect to `wss://` relays (no mixed content).
3. **Create a DoraHacks BUIDL** at `https://dorahacks.io/` (BUIDL page): name, logo, short description, long description, GitHub URL, demo URL, video URL, team members, contact.
4. **Find the BCH Blaze 2026 “Decentralized Identity” bounty** and submit the BUIDL to that bounty section. Use the requirement mapping in §3; explicitly separate “implemented” from “stretch/not implemented”.
5. **Attach or link evidence**: README, `docs/VERIFICATION.md`, screenshots, test reports. A short video (3–5 min) following `docs/DEMO.md` is strongly recommended.
6. **Final pre-submit checks**:
   - Fresh clone + `npm install` + `npm test` + `npm run build` passes.
   - No secrets in git history (`git grep` for `nsec1`, `L1`/`K1` WIF patterns, private key hex; use `gitleaks`/`trufflehog` if available).
   - Demo event and screenshot links resolve publicly.
   - Public relay links/discovery still work (relays are external; record the date).
   - License and README status line updated from “pre-kickoff PoC”.
7. **Submit before the deadline** (check the BCH Blaze 2026 bounty page; do not rely on this note for dates).

### Draft short description

> BCH × Nostr Identity is a self-sovereign identity proof of concept that cryptographically binds a Bitcoin Cash wallet key to a Nostr key. Separate keys are generated in the browser; the BCH key signs a canonical binding statement and the Nostr key signs a NIP-78 event that carries it. Anyone can discover the event on public relays and verify both signatures, the address derivation and key separation offline. A dual-key challenge-response flow demonstrates passwordless login, with BIP21 payments and signed attestations as stretch features. Static app, reusable library, CLI verifier and full verification spec.

### Suggested video outline (3–5 min)

1. 0:00–0:30 — Problem: centralized identity, why BCH + Nostr.
2. 0:30–1:30 — Generate two keys, show binding message, create + verify, publish.
3. 1:30–2:15 — Discover by npub and address; verify offline; tamper rejection.
4. 2:15–3:00 — Challenge-response login; replay rejection.
5. 3:00–3:45 — Payment QR + attestation (stretch).
6. 3:45–4:30 — Architecture, CLI, tests, limitations, next steps.

## 7. Known blockers / caveats to disclose

- **Key rotation/recovery is not implemented.** The relay's NIP-33 replacement means the newest event wins; there is no old-key authorization chain. Say this explicitly; do not claim continuity.
- **No wallet connector.** BCH signing is done by an in-browser key imported/generated via WIF; Paytaca/CashConnect integration is future work.
- **No transaction construction or CashTokens.** BIP21 only.
- **Attestations lack revocation/expiry/W3C VC compliance.**
- **No selective disclosure/privacy credentials.**
- **Public relay flakiness.** In testing, `relay.primal.net` and sometimes `relay.damus.io` accepted; `nos.lol` timed out. Discovery succeeded via public relays. A judge replaying later may see different relay behavior; the local relay test is deterministic.
- **The browser demo stores keys unencrypted** in `localStorage`; it is a demo, not a wallet. Do not use real funds.
- **No external audit.** Treat the cryptography as a well-composed PoC, not a production security guarantee.
- **The test harness uses a machine-specific Chromium path** by default; set `CHROME_PATH` on another machine.
- **No public repo or DoraHacks BUIDL has been created by this session, by instruction.**

## 8. Immediate next steps (priority order)

1. Parent review of code/docs and screenshots; decide on repo name/license.
2. Create public repo; add CI (build + `npm test`) and GitHub Pages.
3. Record a 3–5 minute demo video from `docs/DEMO.md`.
4. Add a short “Implemented vs not implemented” section at the very top of the README/submission (already in §3; make it prominent).
5. (If time) implement key rotation with `prev` + dual old-key authorization; this is the most valuable missing capability for “identity continuity”.
6. (If time) add CashConnect/Paytaca wallet signing so the BCH proof comes from a real wallet, not an in-browser WIF.
7. (If time) add attestation revocation/expiry and a simple reputation view.
8. Submit BUIDL to the bounty; archive the submission URL and date in `knowledge/` per workspace rules.
