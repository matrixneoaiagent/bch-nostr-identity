# BCH × Nostr Identity — Verification Specification v1

Status: proof-of-concept specification, 13 November 2026. This document is normative for the `bchnostr:v1` identity format implemented in this repository. The words MUST, MUST NOT, SHOULD and MAY are used in the usual RFC 2119 sense.

The independent reference implementations are:

- `verifyIdentityEvent(event)` in `src/core/binding.js`
- `node src/cli/verify.mjs --event <file>` (exit status is the result)
- the **Verify** tab of the web app

## 1. Scope

An **identity event** is a Nostr event of kind `30078` that asserts a binding between:

- one BCH P2PKH wallet identity (network + public key + CashAddr), and
- one Nostr identity (x-only BIP-340 public key, i.e. the event author).

Verification requires only the event JSON and the current time. It MUST NOT require a network request, a relay, an account, an API key, a registrar, or the private keys.

## 2. Inputs and output

Input: a JSON object with Nostr event fields `id`, `pubkey`, `created_at`, `kind`, `tags`, `content`, `sig`. Unknown extra fields are ignored.

Optional: a verifier clock `now` (Unix seconds) for expiry/future checks. Default: current system time.

Output: a structured result:

```json
{
  "ok": true,
  "checks": [{ "id": "event_kind", "label": "…", "ok": true, "detail": "…" }],
  "errors": [],
  "warnings": [],
  "identity": {
    "identityId": "bchnostr:v1:<event-id>",
    "eventId": "…",
    "npub": "npub1…",
    "nostrPublicKey": "<64 hex>",
    "bchAddress": "bitcoincash:…",
    "bchPublicKey": "<66 hex>",
    "network": "mainnet",
    "createdAt": 1794594558,
    "createdAtIso": "2026-11-13T18:29:18.000Z",
    "displayName": "…",
    "relays": ["wss://…"]
  },
  "event": { …original event… }
}
```

`ok` is true if and only if every mandatory check passes. Warnings (e.g. testnet, no relay hints) MUST NOT by themselves invalidate the proof, but a verifier MAY surface them.

## 3. Identity verification algorithm

A conforming verifier MUST perform the following steps in order. It MUST fail closed: malformed input, exceptions, invalid encodings or unexpected types are failures, not warnings.

### Step 1 — Event shape

- `event` MUST be a JSON object.
- `kind` MUST be integer `30078`.
- `content` MUST be a string of at most 16,384 UTF-8 bytes.
- `tags` MUST be an array of arrays of strings.
- Exactly one `d` tag MUST exist and its value MUST be exactly `bch-identity`.

Failure identifiers: `event_kind`, `content_size`, `d_tag`.

### Step 2 — Event ID

Compute the NIP-01 serialization:

```text
sha256(JSON.stringify([0, pubkey, created_at, kind, tags, content]))
```

as lowercase hex. It MUST equal `event.id` (lowercase, 64 hex characters).

Failure: `event_id`.

### Step 3 — Nostr signature

- `event.pubkey` MUST be 64 lowercase hex characters (32-byte x-only key).
- `event.sig` MUST be 128 lowercase hex characters (64-byte BIP-340 signature).
- Verify the BIP-340 Schnorr signature over the 32-byte event ID with `event.pubkey`.

Failure: `nostr_signature`. Stop: without a valid Nostr signature the event is not attributable.

### Step 4 — Document

- Parse `event.content` as JSON. It MUST be an object.
- Required non-empty string fields: `type`, `network`, `bchAddress`, `bchPublicKey`, `nostrPublicKey`, `bindingMessage`, `bchSignature`, `bchSignatureAlgorithm`, `bchMessagePrefix`.
- `type` MUST equal `bch-nostr-identity`.
- `version` MUST equal integer `1`.
- `createdAt` MUST be an integer Unix-seconds timestamp.
- `network` MUST be one of `mainnet`, `testnet`.
- `bchSignatureAlgorithm` MUST equal `ecdsa-secp256k1-der-base64`.
- `bchMessagePrefix` MUST equal `bitcoin-signed-message`.

Failure: `document_json`, `document_shape`, `document_type`, `document_version`.

### Step 5 — Identity binding to the event author

- `doc.nostrPublicKey` MUST equal `event.pubkey` exactly (lowercase hex).
- `doc.createdAt` MUST equal `event.created_at`.
- `event.created_at` SHOULD NOT be more than 600 seconds in the future; if it is, emit a warning (clock skew).

Failure: `document_nostr_pubkey`, `document_created_at`.

Rationale: the event signature proves who published the document; this step proves the document was written for that same Nostr key, not copied from someone else.

### Step 6 — Canonical binding message

Parse `doc.bindingMessage` as exactly seven LF-separated lines:

```text
BCH-Nostr Identity Binding
version: <integer 1>
network: <mainnet|testnet>
bch_address: <canonical CashAddr with prefix>
bch_public_key: <66 lowercase hex>
nostr_public_key: <64 lowercase hex>
created_at: <second-aligned ISO-8601 UTC>
```

Strictness requirements:

- No CR bytes, no trailing newline, no extra lines, no extra spaces.
- Values MUST NOT contain control characters.
- `version` MUST be 1.
- `created_at` MUST parse as ISO-8601 and be exactly second-aligned (milliseconds `000`).
- `bch_address` MUST be a valid P2PKH CashAddr whose prefix matches `network`, in canonical encoded form.
- `bch_public_key` MUST be 33-byte compressed hex (prefix `02`/`03`).
- `nostr_public_key` MUST be 32-byte hex.

Rebuild the text from the parsed fields using the exact format. The rebuilt string MUST be byte-identical to `doc.bindingMessage`.

Then require:

- binding `network` = `doc.network`
- binding `bch_address` = `doc.bchAddress`
- binding `bch_public_key` = lowercase `doc.bchPublicKey`
- binding `nostr_public_key` = lowercase `doc.nostrPublicKey`
- binding `created_at` seconds = `doc.createdAt`

Failure: `binding_format`, `binding_fields`.

### Step 7 — BCH signed message

Compute:

```text
digest = SHA256(SHA256(0x18 || "Bitcoin Signed Message:\n" || varint(len(msg)) || msg))
```

where `msg` is the UTF-8 bytes of `doc.bindingMessage`, `0x18` is the single-byte compact-size length of the 24-byte magic string, and `varint` is Bitcoin CompactSize.

- Decode `doc.bchSignature` as base64; it MUST be a DER-encoded ECDSA signature (8–72 bytes).
- `doc.bchPublicKey` MUST be a valid compressed secp256k1 key.
- Verify the ECDSA signature over `digest` with that public key. Low-S is expected; implementations SHOULD reject non-low-S signatures to avoid malleability (libauth's `verifySignatureDER` accepts either and normalizes, so this PoC does not add a separate low-S bit check).

Failure: `bch_algo`, `bch_prefix`, `bch_signature`.

### Step 8 — Address derivation

Derive the P2PKH CashAddr from `doc.bchPublicKey` on `doc.network`:

```text
address = cashaddr_encode(hash160(compressed_pubkey), network_prefix)
```

It MUST equal `doc.bchAddress` (canonical, with prefix). Also independently decode `doc.bchAddress` and require the decoded network equals `doc.network`.

Failure: `bch_address`, `address_format`, `address_network`.

### Step 9 — Key separation

Let `bchX = doc.bchPublicKey[2:66]` (the x-coordinate) and `nostrX = doc.nostrPublicKey`. They MUST NOT be equal. Equality means the same secp256k1 scalar was used for both identities.

Failure: `key_separation`.

### Step 10 — Discovery tag consistency

- Exactly one `b` tag MUST exist and equal `doc.bchAddress`.
- If a `bch` tag exists, it MUST equal `doc.bchAddress`.
- Exactly one `bch-pubkey` tag MUST exist and equal `doc.bchPublicKey` (case-insensitive).

Failure: `tag_consistency`.

Rationale: verifiers query by the single-letter `#b` tag; a valid signature over a document that does not match its lookup tags would let an attacker publish an unverifiable/discoverable mismatch.

### Step 11 — Relay hints

`doc.relays` MUST be an array of at most 12 well-formed `ws://`/`wss://` URLs (no credentials, query or fragment). If absent or empty, emit a warning; relay hints are advisory and MUST NOT affect the cryptographic result.

Failure/warning: `relay_hints`.

### Step 12 — Expiration

If the event has an `expiration` tag (NIP-40), parse it as integer Unix seconds. It MUST be greater than `now`. If it is in the past, the identity is expired.

Failure: `expiration`.

### Step 13 — Optional profile fields

`displayName` (max 64 chars) and `about` (max 280 chars) are optional public text. Invalid length/type SHOULD emit a warning. They MUST NEVER be rendered as HTML.

### Result

The identity is valid if and only if all mandatory checks pass. `identityId` is `bchnostr:v1:` + `event.id`.

## 4. Discovery

A verifier SHOULD query multiple independent relays and deduplicate by event ID. It MUST verify each candidate independently; relay responses are untrusted.

NIP-01 filters:

```json
{ "kinds": [30078], "authors": ["<hex npub>"], "#d": ["bch-identity"], "limit": 10 }
{ "kinds": [30078], "#b": ["bitcoincash:…"], "#d": ["bch-identity"], "limit": 20 }
{ "ids": ["<event id>"], "limit": 5 }
```

Important: NIP-01 only requires relays to index **single-letter** tags. `#d`, `#b`, `#p`, `#t` are valid filter keys; `#bch` is not guaranteed to be indexed and MUST NOT be used for discovery. The event includes both `b` and `bch` tags for compatibility/readability, but filters use `b`.

If several valid events exist for one npub, the app shows all candidates (newest first) and treats the newest as current. A production verifier SHOULD warn if candidates conflict, because v1 has no explicit rotation chain.

## 5. Authentication (challenge–response)

### 5.1 Challenge

The relying app MUST generate a fresh 32-byte random nonce (hex), a domain string, an issue time and an expiry (recommended 5 minutes). It MUST NOT reuse a nonce.

### 5.2 Response

The holder returns a Nostr event of kind `22242` (NIP-42-shaped; not published) signed by the identity's Nostr key, with tags:

- `["challenge", <nonce>]`
- `["domain", <domain>]`
- `["b", <bch address>]`
- `["p", <npub hex>]`

Content JSON contains `type=bch-nostr-auth-response`, `version=1`, `identityEventId`, `domain`, `challenge`, `bchAddress`, `bchPublicKey`, `bchSignature`, `bchSignatureAlgorithm`, `bchMessagePrefix`, `createdAt`, and the canonical `authMessage`.

The BCH signature covers:

```text
BCH-Nostr Authentication
version: 1
domain: <domain>
challenge: <nonce>
identity_event: <identity event id>
bch_address: <address>
bch_public_key: <66 hex>
nostr_public_key: <64 hex>
created_at: <ISO seconds>
```

### 5.3 Verification

A verifier MUST:

1. Require a previously verified identity result (`verifyIdentityEvent`).
2. Parse the challenge and require `expiresAt > now`, valid domain/nonce format, and a TTL ≤ a configured maximum.
3. Reject if the challenge nonce has already been consumed by this verifier.
4. Check the response event ID and BIP-340 signature; `event.kind` MUST be `22242`.
5. Require `event.pubkey` = identity npub, `challenge`/`domain`/`b` tags match, and `p` tag = identity npub.
6. Parse content; require `identityEventId` = identity event ID, `domain`/`challenge`/address/public-key fields match, `createdAt` = `event.created_at`, and `authMessage` is present.
7. Rebuild the canonical auth message and require an exact match.
8. Verify the BCH signature against the identity's BCH public key and address.
9. Require `event.created_at` within ±300 seconds of `now` (and not >600 s in the future).
10. Consume the nonce only after all checks pass. Return a session bound to the identity ID.

Failure identifiers: `identity`, `challenge_format`, `challenge_expiry`, `challenge_reuse`, `auth_kind`, `auth_event_id`, `auth_nostr_signature`, `auth_tag_challenge`, `auth_tag_domain`, `auth_pubkey`, `auth_bch_tag`, `auth_content`, `auth_freshness`, `auth_message`, `auth_bch_signature`.

A verifier that does not persist consumed challenges across restarts is vulnerable to replay within the challenge TTL. This PoC stores them in `localStorage` and documents the limitation.

## 6. Attestations

An attestation is a kind-30078 event with `d=attestation:<subject-npub>:<schema>`, `p` = subject Nostr hex, `b` = subject BCH address, `schema`, `t=bch-nostr-attestation`, signed by the issuer's Nostr key. Its content contains:

- `type=bch-nostr-attestation`, `version=1`
- issuer: `identityEventId`, `nostrPublicKey`, `bchAddress`, `bchPublicKey`
- subject: `nostrPublicKey`, `bchAddress`
- `schema`, `claim`, `createdAt`
- `bchSignature`, algorithm/prefix fields
- `attestationMessage` (canonical)

Canonical attestation text:

```text
BCH-Nostr Attestation
version: 1
issuer_identity: <event id>
issuer_bch_address: <address>
issuer_bch_public_key: <66 hex>
issuer_nostr_public_key: <64 hex>
subject_bch_address: <address>
subject_nostr_public_key: <64 hex>
schema: <schema>
claim: <claim>
created_at: <ISO seconds>
```

Verification MUST check the Nostr event ID/signature, `t` and `schema` tags, issuer signer = content issuer, subject `p`/`b` tags match content, timestamp equality, that the supplied issuer identity event verifies and matches all issuer fields, and that the BCH signature verifies over the rebuilt canonical text. If the issuer identity event is unavailable, the attestation MUST be reported as unverified/pending, even though the Nostr signature may be valid.

v1 has no revocation, expiry, or schema registry.

## 7. Test vector

The public demo event is `fixtures/demo-event.json`. Expected values:

| Field | Value |
|---|---|
| event ID | `516cc72586c6649d9ceadc3647054da38defa6ef6971fd1d578128527ca4eec2` |
| npub | `npub1sqtll80287sc7d78lax3x474v3ywk02rwgl5wjx2wmsx6rkucl9s0er9zr` |
| BCH address | `bitcoincash:qp4ysq9s2ljclr4tpzzwserqndl0hu2xxvfc2tmasn` |
| BCH public key | `02e32808cd7c95f0e272637da9538cca3f94aa4d00fd4a7829221d05d4f7cd064e` |
| Nostr public key | `8017ff9dea3fa18f37c7ff4d1357d56448eb3d43723f4748ca76e06d0edcc7cb` |
| created_at | `1794594558` |
| binding digest (hex) | `39685092a1d5c7b710a5b6c2ac97aa3477ca122b897c1d0276c53db5b91c43b8` |
| BCH signature (base64) | `MEQCIF7UpCSOPue8UWABigUs0SnD7ZZNF5APt+XTJ4oKMYrFAiApeg9+Ye8pIrWcmY+niSkXkbMHsvCg1JA44xVdklfnxQ==` |
| identity ID | `bchnostr:v1:516cc72586c6649d9ceadc3647054da38defa6ef6971fd1d578128527ca4eec2` |

Canonical binding message:

```text
BCH-Nostr Identity Binding
version: 1
network: mainnet
bch_address: bitcoincash:qp4ysq9s2ljclr4tpzzwserqndl0hu2xxvfc2tmasn
bch_public_key: 02e32808cd7c95f0e272637da9538cca3f94aa4d00fd4a7829221d05d4f7cd064e
nostr_public_key: 8017ff9dea3fa18f37c7ff4d1357d56448eb3d43723f4748ca76e06d0edcc7cb
created_at: 2026-11-13T18:29:18.000Z
```

Expected: `verifyIdentityEvent()` returns `ok: true` with 20 checks passing and no errors.

Command:

```bash
node src/cli/verify.mjs --event fixtures/demo-event.json
# exit 0
```

## 8. Negative test matrix

These are enforced by `test/e2e.mjs` and `test/browser.mjs`:

| Mutation | Expected failing check |
|---|---|
| Flip a byte in `bchSignature`, re-sign Nostr event | `bch_signature` |
| Change `bindingMessage` network, re-sign | `binding_format` and/or `bch_signature` |
| Replace address + pubkey in document, re-sign | `binding_fields`, `bch_signature`, `tag_consistency`, `bch_address` |
| Copy Alice's document into an event signed by Bob | `document_nostr_pubkey` |
| Use the same scalar for BCH and Nostr | `key_separation` |
| Add past `expiration` tag | `expiration` |
| Change `b` tag to another address | `tag_consistency` |
| Tamper event content without re-signing | `event_id`, `nostr_signature` |
| Replay a consumed auth challenge | `challenge_reuse` |
| Expired auth challenge | `challenge_expiry` |
| Auth response for another identity | `auth_pubkey`, `auth_content` |
| Tamper live BCH auth signature, re-sign Nostr event | `auth_bch_signature` |
| Change attestation claim, re-sign Nostr event | `attestation_message`, `issuer_bch_signature` |
| Verify attestation against the wrong subject | `expected_subject` |
| Publish invalid event to the test relay | relay returns `OK false` |

## 9. Interoperability notes

- **Do not use `#bch` filters.** Use `#b` (plus `#d`) for address discovery.
- **CashAddr canonicalization:** reject mixed-case/legacy addresses. Prefix must be present in the document and match `network`.
- **BCH signed-message library differences:** some libraries prepend the magic string without the compact-size byte. The digest above is the Bitcoin Core/Electron Cash convention; use a known-good implementation or the test vector.
- **Nostr libraries** may cache `verified` results on event objects. Always verify a fresh object from JSON; never trust a `verified` flag from an untrusted source.
- **Time:** use a trusted clock. A verifier with a wrong clock may reject fresh auth or accept an expired challenge.
- **NIP-33 replacement:** relays may keep only the newest event per `(kind,pubkey,d)`. A verifier that needs historical identity versions must archive them itself.
