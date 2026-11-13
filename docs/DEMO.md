# Demo script (5–7 minutes)

A repeatable script for a live demo or a recorded video. Use throwaway keys only. If public relays are slow, use the local relay fallback.

## Setup

```bash
npm install
npm run build
npm run serve
# http://127.0.0.1:8080
```

Optional local relay (deterministic/offline):

```bash
npm run relay
# ws://127.0.0.1:7799
```

In the app sidebar, add `ws://127.0.0.1:7799` and remove public relays for the local demo. Keep public relays for the network demo.

Prepare a second browser profile/window (e.g. a private window) for Bob. Each browser profile has its own `localStorage` and therefore its own keys.

## Scene 1 — Create Alice (90 s)

1. Tab **Identity**. Point out the two independent key cards.
2. Click **Generate both keys**. Show the BCH CashAddr and the Nostr npub.
3. Click **reveal** on WIF/nsec briefly, then hide again. Say: “These never leave the tab; the app has no backend and makes no key-related network request.”
4. Enter display name `Alice Demo`, about `Issuer identity for the BCH x Nostr PoC`.
5. Scroll to **Binding statement**. Read the exact seven lines:
   - version, network, BCH address, BCH public key, Nostr public key, timestamp.
6. Click **Create signed identity**. Expected: green **✓ valid**, 20 checks.
7. Point out:
   - *Nostr event ID matches SHA-256 commitment*
   - *Nostr Schnorr signature verifies*
   - *BCH ECDSA signature verifies over binding message*
   - *P2PKH address is derived from the BCH public key*
   - *BCH and Nostr keys are distinct*
   - *Discovery tags match the signed document*
8. Click **Publish to relays**. Expected per-relay accepted/failed rows. At least one relay must accept; with public relays, `relay.primal.net` accepted in testing, `relay.damus.io` was intermittent, `nos.lol` timed out sometimes.

Screenshot: `evidence/01-identity-proof.png`.

## Scene 2 — Discover and verify (60 s)

1. Tab **Discover**. Click **My npub**, or paste Alice's npub.
2. Click **Discover**. Expected: one candidate, **✓ verified**, query type `npub`.
3. Point out the result card: npub, BCH address, event ID, identity ID, timestamp.
4. Click **Verify details**. Expected: **✓ valid identity** and the full checklist.
5. Say: “This verification ran locally. The only network step was fetching the signed event; the cryptographic checks need no server.”

Screenshot: `evidence/02-discover.png`, `evidence/03-verify.png`.

## Scene 3 — Authenticate (60 s)

1. Tab **Authenticate**. Active identity should be Alice Demo, badge **keys held here**.
2. In the left **Verifier** panel, domain `demo.bch-identity.local`, click **Generate challenge**.
3. In the right **Signer** panel, the challenge is prefilled. Click **Sign challenge with active identity**.
4. Click **Send to verifier (same tab)**, then **Verify login**.
5. Expected: **Authenticated**, **✓ session open**, session bound to Alice's npub and BCH address, all checks green.
6. Click **Verify login** again. Expected: **Authentication rejected**, **✗ denied**, *Challenge has not been used before: Replay detected*.
7. Say: “Both keys signed the fresh nonce. The nonce is single-use, so a captured response is useless.”

Screenshots: `evidence/04-auth-success.png`, `evidence/05-auth-replay.png`.

## Scene 4 — Two identities, payment and attestation (120 s)

1. Open a private window at the same URL (separate `localStorage`). Generate Bob's keys, name `Bob Demo`, create, publish.
2. Back in Alice's window, tab **Pay & attest**. Paste Bob's npub and click **Resolve**. Expected: Bob's verified BCH address.
3. Enter `0.001` BCH, label `Coffee`, click **Generate payment link**. Show the BIP21 URI and QR. Say: “The address came from a verified identity, not a copied string.”
4. In the attestation card, paste Bob's npub, click **Resolve subject address from npub**, select `membership`, claim `Core contributor since 2026`, click **Create signed attestation**. Expected: **✓ verified**, 14 checks.
5. Click **Publish attestation**. Expected: accepted relay row.
6. Say: “This is a third-party claim signed by Alice's Nostr key and independently wallet-signed. It has no central registry.”

Screenshot: `evidence/06-pay-and-attest.png`.

## Scene 5 — Tamper proof (30 s)

1. Back in **Verify**, paste a modified copy of Alice's event (change one character in `bchAddress` inside the content without re-signing).
2. Click **Verify identity**. Expected: **✗ verification failed**, *Nostr event ID does not match the signed content* and *Nostr event signature is invalid*.
3. Say: “Any change to the document breaks the event ID and the Schnorr signature; even if an attacker re-signs with the Nostr key, the BCH signature still fails. That case is covered by the automated tests.”

Screenshot: `evidence/07-tamper-rejected.png`.

## Scene 6 — Independent CLI (45 s)

In a terminal:

```bash
node src/cli/verify.mjs --event fixtures/demo-event.json
# ✓ VALID … 20 checks; exit 0

node src/cli/verify.mjs --npub npub1sqtll80287sc7d78lax3x474v3ywk02rwgl5wjx2wmsx6rkucl9s0er9zr
# discovers from public relays; ✓ VALID

node src/cli/verify.mjs --address bitcoincash:qp4ysq9s2ljclr4tpzzwserqndl0hu2xxvfc2tmasn
# ✓ VALID

node src/cli/verify.mjs --id 516cc72586c6649d9ceadc3647054da38defa6ef6971fd1d578128527ca4eec2
# ✓ VALID

# Optional: the actual UI over public relays
npm run test:browser:public
```

Point out that the CLI is a separate implementation path from the browser UI and verifies the same event.

## Scene 7 — Tests (optional, 60 s)

```bash
npm test
# 26 passed, 0 failed

npm run test:browser
# 23 browser checks, screenshots regenerated
```

Mention the public relay evidence:

- `evidence/public-relay-report.json`
- `evidence/public-discovery-by-address.log`
- `evidence/public-discovery-by-npub.log`

## Fallback if public relays are unreachable

```bash
npm run relay   # terminal 1
npm run serve   # terminal 2
```

In the sidebar, remove public relays and add `ws://127.0.0.1:7799`. Publish and discover locally. State clearly: “This is a local NIP-01 relay for the demo; the same event and verification work over public relays, as recorded in the evidence files.”

## Q&A talking points

- **Why not just put the address in a Nostr profile?** A profile field is unsigned metadata. Here the BCH key signs a statement that commits to the npub, and the npub signs the event. Copying either half fails.
- **Why not use one key?** The bounty forbids it; the verifier rejects it; separate blast radius.
- **What if a relay lies?** It cannot forge signatures. It can withhold; use multiple relays or share the event directly.
- **Where is the identity stored?** On relays as a normal event, and offline in the app/CLI. No server.
- **Can I rotate my wallet?** The newest event wins on relays, but v1 lacks an explicit old-key rotation proof; that is the top next step.
- **Is this a DID?** It is DID-shaped but not a registered DID method. Mapping is future standardization work.
- **Real funds?** No. The demo keys are throwaway and the app does not sign transactions.
