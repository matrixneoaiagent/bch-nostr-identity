# Architecture

This document describes the protocol, components and design decisions of the BCH × Nostr Identity proof of concept. The normative verification algorithm is in [VERIFICATION.md](VERIFICATION.md).

## 1. Goals and non-goals

### Goals

- Let a user create a self-sovereign identity from two keys they control: one BCH wallet key and one Nostr key.
- Prove, cryptographically, that the holder of the BCH key approved linking that exact wallet to that exact Nostr identity.
- Publish the proof as ordinary Nostr data so any third party can discover and verify it without a central server.
- Keep private keys client-side; never require the same private key for both identities.
- Support live authentication with a challenge–response flow that proves both keys at login time.
- Provide a reusable core library, an independent CLI verifier, and a clear protocol specification that other wallets/clients could adopt.

### Non-goals in this PoC

- Custody, recovery, inheritance, or encrypted cloud backup.
- A production wallet UI or transaction signing.
- A complete W3C DID method or full Verifiable Credentials data model.
- Anonymous or selective-disclosure credentials.
- CashToken commitments or on-chain identity transactions.
- Defending against a compromised browser, compromised operating system, or a malicious relay that withholds data.

## 2. Actors and trust boundaries

```text
┌────────────────────────────── Browser (user) ──────────────────────────────┐
│  BCH private key ──► BCH signed binding ─┐                                  │
│  Nostr private key ─► Nostr event signature ──► signed event               │
│  localStorage (demo key store)              │                              │
└──────────────────────────────────────────────┼──────────────────────────────┘
                                               │ publish / query
                        ┌──────────────────────▼──────────────────────┐
                        │  Independent public Nostr relays (NIP-01)   │
                        │  store signed events by id / tag / author   │
                        └──────────────────────┬──────────────────────┘
                                               │ retrieve event
┌──────────────────────────────────────────────▼──────────────────────────────┐
│ Third-party verifier (browser tab, CLI, another app)                        │
│  1. Recompute event id       4. Verify BCH signature                         │
│  2. Verify Nostr Schnorr sig 5. Re-derive BCH address                         │
│  3. Parse canonical binding  6. Reject key reuse / bad tags                  │
└─────────────────────────────────────────────────────────────────────────────┘
```

Trust assumptions:

- The user controls their device and browser at signing time.
- The verifier has a correct clock (for freshness/expiry checks).
- At least one relay the verifier queries returns the event (or the verifier receives the event out of band).
- Relays are untrusted transport: they cannot forge a valid event, only withhold or reorder data. The verifier checks signatures and IDs itself.
- A Nostr key compromise lets the attacker publish a new identity document for the same npub, but cannot forge the BCH proof for an address whose key they do not control. Continuity/rotation is a known gap (see §9).

## 3. Components

| Path | Responsibility |
|---|---|
| `src/core/bch.js` | Key generation/import (WIF), P2PKH CashAddr derivation, BCH signed-message digest, ECDSA sign/verify, key-reuse detection. |
| `src/core/binding.js` | Canonical binding message, identity document creation, tag construction, full `verifyIdentityEvent()` checklist. |
| `src/core/nostr.js` | npub/nsec handling, relay publish/query via `nostr-tools`, discovery by npub/address/event ID. |
| `src/core/auth.js` | Random challenge, canonical auth message, dual-signed response, replay/freshness verification. |
| `src/core/attestation.js` | Signed third-party claims with an issuer identity proof and subject binding. |
| `src/core/payment.js` | BIP21 URI construction/parsing with exact sat conversion. |
| `dist/lib/bch-nostr-identity.mjs` | Optional bundled ESM library for other apps (dependencies external). |
| `src/web/` | Static app: key management, binding preview, publish, discovery, verification checklist, login demo, payment/attestation view. |
| `src/cli/` | Demo identity generator, publisher, independent verifier (offline and relay discovery). |
| `test/` | Minimal NIP-01 relay, deterministic E2E, Playwright browser test, static server, public relay check. |

The core library is environment-agnostic (browser + Node). It has no backend dependency. Relay functions require a global `WebSocket` (browsers and Node 20+ provide one). `npm run build:lib` emits a bundled ESM entry point at `dist/lib/bch-nostr-identity.mjs` with npm dependencies left external for reuse by wallets and clients.

## 4. Keys and addresses

- **BCH:** 32-byte secp256k1 private key, compressed public key, P2PKH CashAddr (`bitcoincash:` mainnet / `bchtest:` testnet). WIF import/export follows the network. Only P2PKH is accepted by this PoC.
- **Nostr:** 32-byte BIP-340 secret key, x-only public key, bech32 `npub`/`nsec`.
- **No key reuse:** the app generates independent keys with the platform CSPRNG. The verifier compares the BCH compressed public key's x-coordinate with the Nostr x-only key and rejects the identity if they match. This catches the common mistake of using the same scalar for both.
- Keys stay in the browser. In this PoC they are stored unencrypted in `localStorage` so a reload works; production should use an encrypted vault or hardware signer.

## 5. Protocol v1

### 5.1 Binding message

Exact UTF-8 text, LF newlines, no trailing newline, no extra spaces:

```text
BCH-Nostr Identity Binding
version: 1
network: mainnet
bch_address: bitcoincash:qp4ysq9s2ljclr4tpzzwserqndl0hu2xxvfc2tmasn
bch_public_key: 02e32808cd7c95f0e272637da9538cca3f94aa4d00fd4a7829221d05d4f7cd064e
nostr_public_key: 8017ff9dea3fa18f37c7ff4d1357d56448eb3d43723f4748ca76e06d0edcc7cb
created_at: 2026-11-13T18:29:18.000Z
```

Field values cannot contain newlines. `created_at` is second-aligned ISO-8601 UTC and equals the Nostr event's `created_at`. The verifier rebuilds this text from the parsed fields and requires an exact match, preventing ambiguous/duplicate field tricks.

### 5.2 BCH signature

The BCH proof uses the widely supported “Bitcoin Signed Message” construction:

```text
digest = SHA256(SHA256(
  0x18 || "Bitcoin Signed Message:\n" || varint(len(message)) || message
))
signature = low-S ECDSA secp256k1(digest, bch_private_key), DER encoded, base64
```

`0x18` is the compact-size length of the 24-byte magic string. This is the format produced by Electron Cash and compatible BCH wallets, so a future wallet connector can sign the same statement without exporting the key. The PoC verifies DER; it does not require a recovery id because the public key is part of the document and the address is re-derived from it.

Why include the BCH public key as well as the address? The address commits to the key via `hash160`, but including the key makes the proof self-contained and lets the verifier derive the address directly instead of trusting a supplied address. The address is still explicitly checked.

### 5.3 Nostr event

Kind **30078** (NIP-78 application-specific data, addressable), with:

```json
[
  ["d", "bch-identity"],
  ["b", "bitcoincash:qp4ysq…"],
  ["bch", "bitcoincash:qp4ysq…"],
  ["bch-pubkey", "02e328…"],
  ["t", "bch-nostr-identity"],
  ["client", "bch-nostr-identity-poc"]
]
```

- `d = bch-identity` namespaces this application and makes the event replaceable per NIP-33: the latest event for an npub wins on a conforming relay.
- `b` is the **single-letter** address tag used for discovery. NIP-01 only requires relays to index single-letter tags; the earlier `#bch` filter failed on public relays, which is why `b` is the canonical lookup tag. `bch` is a human-readable mirror.
- `t` is the single-letter topic tag used by the app and attestation queries.
- `client` is informational only.

Event content is the compact JSON identity document:

```json
{
  "type": "bch-nostr-identity",
  "version": 1,
  "network": "mainnet",
  "bchAddress": "bitcoincash:qp4ysq…",
  "bchPublicKey": "02e328…",
  "nostrPublicKey": "8017ff…",
  "bindingMessage": "BCH-Nostr Identity Binding\nversion: 1\n…",
  "bchSignature": "MEQCIF7UpCSO…",
  "bchSignatureAlgorithm": "ecdsa-secp256k1-der-base64",
  "bchMessagePrefix": "bitcoin-signed-message",
  "createdAt": 1794594558,
  "relays": ["wss://relay.damus.io", "wss://nos.lol", "wss://relay.primal.net"],
  "displayName": "BCH × Nostr Demo",
  "about": "Optional public text"
}
```

`displayName` and `about` are optional, length-limited, control-character-stripped, and rendered as text (never HTML). They are public.

The Nostr event ID is the SHA-256 of the NIP-01 serialization and therefore commits to all content and tags. The Nostr signature commits to the event ID. The BCH signature commits to the Nostr public key, so copying the document under another npub fails even if the attacker re-signs the event.

### 5.4 Identity ID

```text
bchnostr:v1:<nostr-event-id>
```

The npub remains the stable namespace; the event ID identifies a specific signed binding. A future version can add a `prev` link and dual-key rotation proof.

### 5.5 Discovery

NIP-01 filters used:

| Query | Filter |
|---|---|
| npub | `{ kinds:[30078], authors:[hex pubkey], "#d":["bch-identity"], limit:10 }` |
| BCH address | `{ kinds:[30078], "#b":["bitcoincash:…"], "#d":["bch-identity"], limit:20 }` |
| event ID | `{ ids:[event_id], limit:5 }` |
| attestations for subject | `{ kinds:[30078], "#p":[hex pubkey], "#t":["bch-nostr-attestation"], limit:100 }` |

There is no index server. Any relay that implements NIP-01 can serve the data; the verifier deduplicates and verifies every candidate. If relays disagree or withhold, the user can paste the event or use another relay.

### 5.6 Authentication

A relying app creates:

```json
{
  "type": "bch-nostr-auth-challenge",
  "version": 1,
  "challenge": "<32-byte hex nonce>",
  "domain": "demo.bch-identity.local",
  "createdAt": "2026-11-13T18:31:00.000Z",
  "expiresAt": "2026-11-13T18:36:00.000Z"
}
```

The holder returns a kind-22242 event (NIP-42-shaped, but app-specific and **not published**) with `challenge`, `domain`, `b`, `p` tags and content containing a fresh BCH signature over:

```text
BCH-Nostr Authentication
version: 1
domain: demo.bch-identity.local
challenge: <nonce>
identity_event: <identity event id>
bch_address: bitcoincash:…
bch_public_key: 02…
nostr_public_key: 80…
created_at: 2026-11-13T18:31:02.000Z
```

The verifier checks the Nostr signature, the challenge/domain tags, the identity event ID, the BCH signature, freshness (±5 minutes), and single-use nonce consumption. The challenge is not reused.

### 5.7 Attestations

Kind 30078, `d = attestation:<subject-npub>:<schema>`, tags:

```json
[
  ["d", "attestation:npub1…:membership"],
  ["p", "<subject hex pubkey>"],
  ["b", "bitcoincash:<subject address>"],
  ["schema", "membership"],
  ["t", "bch-nostr-attestation"],
  ["client", "bch-nostr-identity-poc"]
]
```

Content includes issuer identity event ID, issuer keys/address, subject keys/address, schema, claim, timestamp, and a BCH signature over a canonical attestation statement. The Nostr event is signed by the issuer's Nostr key. Verification requires the issuer's identity event (to prove the issuer's npub↔wallet binding) and checks the BCH signature over the claim.

This is a credential primitive, not a W3C VC. It has no revocation registry or expiry in v1.

### 5.8 Payments

`buildPaymentUri()` produces BIP21:

```text
bitcoincash:qp4ysq…?amount=0.001&label=Coffee&message=Payment%20to%20npub1…
```

The address comes only from a verified identity. The app renders a QR and an `Open in wallet` link. It does not construct/sign BCH transactions; a wallet such as Paytaca handles payment. CashTokens are not included.

## 6. End-to-end flow

```text
User                         App                        Relays                Verifier
 │ generate BCH + Nostr keys   │                           │                      │
 │────────────────────────────►│                           │                      │
 │ create binding              │                           │                      │
 │────────────────────────────►│ BCH sign(message)         │                      │
 │                             │ Nostr sign(event)         │                      │
 │ publish                     │──────────────────────────►│ store event          │
 │                             │                           │                      │
 │                             │                           │◄─────────────────────│ query by npub/#b
 │                             │                           │─────────────────────►│ event
 │                             │                           │                      │ verify id+sigs+addr
 │                             │                           │                      │ show ✓/✗
 │                             │                           │                      │
 │ login: challenge            │◄──────────────────────────────────────────────────│
 │ sign both proofs            │──────────────────────────────────────────────────►│ verify + consume nonce
```

## 7. Design decisions

### Why two signatures instead of one?

A Nostr signature alone proves only the Nostr key. A BCH signature alone proves only the wallet and could be replayed onto a different npub. The binding message commits to both keys, and the Nostr event wraps the BCH proof. Both signatures are required, and each covers the other side of the link.

### Why not use the same key for BCH and Nostr?

The requirements explicitly forbid it, and it is bad practice: reusing a secp256k1 scalar across protocols increases blast radius and can leak the key through cross-protocol nonce/signature issues. The app generates independent keys and the verifier rejects reuse (x-coordinate equality).

### Why NIP-78 kind 30078?

It is an existing “application-specific data” convention, addressable (`d` tag), widely accepted by relays, and does not require inventing a new event kind that relays may reject. A dedicated kind could be proposed later; it is not necessary for the PoC.

### Why a BCH signed message instead of a transaction?

A signed message is off-chain, free, fast, and supported by existing BCH wallets. An on-chain commitment would add fees, confirmation latency, and transaction-graph privacy leakage without adding cryptographic assurance for this use case. The bounty lists BCH-backed commitments as a stretch goal; here the off-chain proof is the better fit. See limitations for what on-chain commitments could add.

### Why `#b` and not `#bch`?

NIP-01 says relays should index single-letter tags. The first iteration used `#bch`; it verified locally but public relays returned nothing for address lookups. Switching to `#b` made public discovery work. This is documented because it is a real interoperability trap for other BCH/Nostr projects.

### Why include a timestamp?

It gives the signature a bounded context and supports freshness checks/audit. It is not a substitute for revocation; identity events are long-lived. The verifier does not reject old identities (they are allowed to exist), but it does reject future-dated events beyond clock skew and expired NIP-40 tags.

## 8. Interoperability

- **BCH wallets:** the BCH proof uses the standard “Bitcoin Signed Message” digest and DER ECDSA. A wallet that can sign a message with a P2PKH key can act as the BCH side without exposing the key. The current app generates/imports WIF because a generic wallet-connect flow is out of scope.
- **Nostr clients:** the identity is a normal kind-30078 event with normal BIP-340 signatures. Any NIP-01 client can fetch it. No custom relay extension is required.
- **Other apps:** `src/core/` is a small ESM library; `verifyIdentityEvent(event)` returns a structured checklist. The CLI is a reference independent implementation.
- **DIDs/VCs:** the data model maps cleanly to a DID document (npub as controller, BCH address as verification method) and to a VC issuer/subject model. This PoC intentionally does not claim full DID/VC compliance; that would be the next standardization step.

## 9. Future work

1. **Key rotation/recovery:** add a `prev` event ID and signatures from the old BCH and Nostr keys over the new binding, so continuity is verifiable even after relay replacement. Add social/guardian recovery with explicit user consent.
2. **Wallet connector:** integrate CashConnect/Paytaca so the BCH signature is produced by the user's wallet instead of an in-browser key.
3. **Attestation lifecycle:** revocation events, expiry, schemas, and W3C VC export.
4. **Selective disclosure:** commit to attribute hashes and reveal only chosen fields; keep the base identity minimal.
5. **CashTokens/on-chain commitments:** optional token or OP_RETURN anchoring for persistence independent of relays, with a clear cost/benefit analysis.
6. **Relay diversity and privacy:** query over Tor, rotate relays, avoid leaking the full npub/address pair to every relay, and support NIP-42 auth for relays that require it.
7. **Production key storage:** WebAuthn/passkey-encrypted vault, hardware wallet signing, and explicit backup/recovery UX.
