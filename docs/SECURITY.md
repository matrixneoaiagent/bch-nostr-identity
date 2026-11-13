# Security notes

**Status: unaudited proof of concept. Do not use with real funds.** The demo keys are throwaway. The browser stores keys unencrypted in `localStorage` for convenience.

## 1. Assets and trust boundaries

| Asset | Where it lives | Impact if compromised |
|---|---|---|
| BCH private key / WIF | Browser `localStorage`; optional WIF export | Loss of wallet funds (if the address holds funds), ability to sign bindings/auth for that wallet |
| Nostr secret key / nsec | Browser `localStorage`; optional nsec export | Impersonation of the npub, ability to publish/rotate the identity document and sign auth challenges |
| Identity link (npub ↔ BCH address) | Public Nostr event | Privacy loss; linkability of wallet and social identity |
| Attestation claims | Public Nostr events | Reputational impact; no funds at risk |
| Funds | Not handled by this PoC | No transaction construction or custody |

Trusted computing base: the browser, the operating system, the CSPRNG, `@bitauth/libauth`, `nostr-tools`/`@noble` curves and hashes, and the user's ability to check the domain/identity they are authenticating to.

## 2. Threats and mitigations

### Forged identity binding

An attacker without either private key cannot create a valid event: the event ID and Nostr Schnorr signature are checked against the event content, and the BCH ECDSA signature is checked over a message that commits to both public keys, the address, network and timestamp. A valid binding requires both keys.

### Copy/replay under another Nostr identity

Alice's document includes `nostr_public_key = Alice`. If Bob copies the document and signs a new event with his own key, the Nostr signature is valid but `document_nostr_pubkey` fails (and the BCH signature still commits to Alice's npub). The event also has a different ID. Covered by `test/e2e.mjs`.

### Same key used for BCH and Nostr

Using one scalar for both is forbidden by the bounty and is poor key hygiene. The verifier compares the BCH compressed public key's x-coordinate with the Nostr x-only key and rejects equality. The app generates independent keys and refuses to create an identity with reused key material (except an explicit test-only flag).

### Theft of one key

- **BCH key stolen:** the attacker can sign new bindings for that wallet and can authorize spending. They cannot sign as the user's Nostr key. The user must move funds and rotate the wallet; v1 has no on-chain revocation.
- **Nostr key stolen:** the attacker can publish a new kind-30078 event for the same npub (possibly binding a different wallet), sign auth challenges, and issue attestations as that npub. They cannot produce a BCH signature for a wallet whose key they do not control, but the *new* binding they publish is valid for their own wallet. v1 has no rotation chain proving continuity from the old event; a verifier seeing only the newest relay event cannot tell an authorized rotation from a hostile replacement. This is a significant limitation, documented in [LIMITATIONS.md](LIMITATIONS.md). Key rotation with old-key authorization is the top post-hackathon priority.

### Replay of authentication responses

Challenges are 32-byte random nonces, expire after five minutes, and are consumed by the verifier after success. The response also binds the identity event ID, domain, address, both public keys and a timestamp. Replaying a captured response is rejected by `challenge_reuse` (tested). If a verifier keeps used challenges only in memory, a restart can reopen a replay window; the browser demo persists them in `localStorage`, and a production service must store them server-side.

### Relay attacks

Relays are untrusted. They can:

- withhold an event (censorship / availability failure),
- return stale or conflicting events (verifier checks all candidates and warns; v1 lacks a rotation chain),
- observe IP addresses and query patterns (metadata leakage).

They cannot forge an event, alter signed content, or produce a valid BCH proof. The verifier can operate entirely offline on a pasted event. Using multiple relays reduces censorship risk. The PoC does not implement Tor, relay authentication (NIP-42), or private information retrieval.

### Malicious verifier / relying app

A verifier only needs public data and signatures. Authentication responses reveal the npub, BCH address and a signed challenge to that app; they do not reveal private keys. The app could still phish the user or misuse the signed statement. The `domain` field binds the response to the app's domain; users should verify the domain before signing. This PoC's domain is a demo string and is not a substitute for TLS/browser origin checks.

### Browser/XSS and local key storage

- The app is static, bundles all code locally, uses no third-party runtime scripts or CDNs, and sets a strict Content-Security-Policy (`script-src 'self' 'wasm-unsafe-eval'`; `connect-src ws: wss:`; no inline scripts/styles).
- All dynamic values are HTML-escaped before insertion. Profile text is treated as text, not HTML.
- `wasm-unsafe-eval` is required by libauth's WebAssembly secp256k1 implementation. It permits WASM compilation, not arbitrary JS `eval`.
- Keys are in `localStorage`, readable by any script that achieves same-origin execution. A browser extension, malicious dependency, compromised site, or XSS could steal them. Production should use an encrypted vault, WebAuthn/passkey wrapping, or a hardware wallet; the PoC should be run in a dedicated browser profile and cleared after demos.
- There is no key backup/export encryption. WIF/nsec export is a deliberate demo feature and is dangerous in real use.

### Phishing and impersonation

Anyone can set `displayName` to any string and publish an identity. Users MUST compare the full npub (and ideally BCH address) out of band; names are not unique. The verifier displays the npub/address and never treats a display name as authoritative. Attestations are only as trustworthy as the issuer identity and the claim; no reputation score is computed.

### Address/network confusion

The document declares `network`, and the address prefix must match (`bitcoincash:` vs `bchtest:`). The verifier re-derives the address from the public key and rejects mismatches. Legacy Base58 addresses are not accepted. A testnet identity emits a warning and must not be used to receive mainnet funds. Verify the address before sending funds; BIP21 links can be modified by malware.

### Signature malleability and algorithm details

- ECDSA signatures are DER, base64, RFC6979 deterministic, low-S when produced by libauth. The verifier accepts DER and normalizes; it does not rely on a recovery id.
- Nostr uses BIP-340 Schnorr, which is non-malleable.
- SHA-256 double-hashing for the BCH message digest follows the long-standing Bitcoin/BCH convention.
- No custom cryptography is implemented. `@bitauth/libauth` provides secp256k1/address/hash primitives; `nostr-tools` provides BIP-340 and NIP-01 serialization.

### Supply chain

Dependencies are pinned in `package-lock.json`. The bundle is built with esbuild from local `node_modules`; there is no runtime CDN. A production release should pin hashes, review dependency updates, and sign release artifacts.

### Denial of service / spam

Publishing is permissionless; relays may rate-limit or reject events. The app limits identity content to 16 KiB and profile fields, but an attacker can still publish many identities. Verifiers should apply local rate limits and treat relay hints as untrusted. Attestations have no cost, so spam/revocation policy is future work.

## 3. Privacy

The identity link is intentionally public. Publishing an identity reveals:

- the npub and BCH address association,
- the fact that the user controls both,
- optional display name/about,
- relay hints and timestamps.

This is enough to cluster on-chain activity with a Nostr persona. Users who need privacy should use a fresh BCH address and npub dedicated to the identity, avoid personal data in `about`, and consider selective-disclosure credentials (not implemented). Relays see the verifier's IP and queries. The demo does not use Tor.

## 4. Operational recommendations

- Use a dedicated browser profile with no extensions for demos.
- Never use the demo keys for funds; never send funds to the published demo address.
- Verify the full npub and address, not a display name.
- Check the application domain before signing an auth challenge.
- Prefer multiple relays and compare candidates.
- Clear the browser session after a demo (`Clear browser session`).
- Treat attestations as claims, not verified facts, unless you trust the issuer's identity and claim process.
- For production: encrypted key storage, hardware signing, rotation/recovery, revocation, audited dependencies, and a formal protocol review.

## 5. Reporting

This is a pre-kickoff PoC. If you find a protocol or implementation flaw, open a private security advisory in the eventual public repository (or contact the maintainers directly) rather than publishing an exploit before a fix. Include the event JSON, the verification result and the expected/actual behavior.
