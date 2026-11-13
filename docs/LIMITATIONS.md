# Limitations and honest scope

This PoC is deliberately focused. It demonstrates the cryptographic core and a usable end-to-end flow; it is not a production identity system. The table below is the honest boundary of what is claimed.

## 1. Implemented vs not implemented

| Area | Implemented | Not implemented / caveat |
|---|---|---|
| Key creation | BCH key + independent Nostr key in browser; WIF/nsec import | No hardware wallet, CashConnect/Paytaca wallet connector, passkey, or encrypted vault |
| Key storage | `localStorage`, survives reload; clear-session button | Unencrypted at rest; no backup, inheritance, or recovery phrase UX |
| Binding | BCH signed message + Nostr event signature; canonical message; key-separation rejection | No on-chain anchor, no multi-signature/guardian approval |
| Discovery | NIP-78 kind 30078, `#b`/`#d` filters, npub/address/event lookup, dedupe/verify | No relay authentication, no Tor/private retrieval, no relay health scoring |
| Verification | 20-check offline verifier in browser and CLI; tamper matrix | No formal proof/audit; relies on libauth/noble correctness |
| Authentication | Dual-key challenge-response, domain binding, TTL, single-use nonce | Demo verifier is same-page; production needs server-side nonce storage/session management |
| Attestations | Signed issuer claims with subject binding and BCH proof | No revocation, expiry, schema registry, reputation aggregation, or W3C VC compliance |
| Payments | BIP21 URI + QR resolved from verified identity | No transaction construction/signing, no amount validation on-chain, no CashTokens |
| Rotation/recovery | Relays apply NIP-33 replacement; newest event wins | No explicit rotation proof, no old-key authorization, no recovery/social recovery |
| Privacy | Optional minimal profile; no PII required | Public link between npub and BCH address; no selective disclosure, nullifiers, or ZK |
| Standardization | NIP-01/78, BIP-340, BCH signed message conventions, BIP21 | No registered DID method, no formal VC schema, no BIP for the binding format |
| Interoperability | Reusable ESM core library, CLI, verification spec | Not published to npm; no mobile SDK; browser API not stable |
| BCH commitments | None | No OP_RETURN/CashTokens anchoring; analysis of trade-offs only |

## 2. Key rotation and recovery (largest gap)

Because the identity event is addressable (`kind 30078`, `d=bch-identity`), a conforming relay keeps only the newest event for an npub. The current verifier:

- accepts any valid binding for that npub, and
- cannot distinguish an authorized wallet change from a hostile replacement by a compromised Nostr key.

This is acceptable for a link proof (both keys still must sign the new event) but **not sufficient for durable identity continuity**. A production design should add:

```text
- a `prev` tag pointing at the prior event ID,
- a rotation statement signed by the old BCH key and the old Nostr key,
- the new binding signed by the new BCH and Nostr keys,
- a verifier rule that requires the chain for "same identity" claims,
- a social/guardian recovery policy with explicit user consent.
```

Until then, applications should treat the npub as the stable name and display the current verified wallet, but should not silently migrate funds/trust based on a new event.

## 3. Not a wallet

The app generates BCH keys and displays an address, but it does not:

- scan UTXOs or build/sign transactions,
- support CashTokens or token-aware addresses,
- connect to Paytaca/CashConnect,
- guarantee that the demo address is safe to receive funds.

The demo address is a throwaway key. **Never send real funds to it.** BIP21 payment links are produced for a verified address, but the actual payment is made in an external wallet.

## 4. Privacy limitations

- Publishing the identity links the npub and BCH address forever (or until relays delete it). On-chain analysis can cluster the address with other activity.
- `displayName`/`about` are public and could contain personal data. The UI warns but cannot prevent it.
- Relay queries reveal the npub/address being looked up and the verifier's IP.
- Attestations reveal a social graph (issuer → subject) publicly.
- No selective disclosure, range proofs, nullifiers, or unlinkable credentials.
- The BCH signature is a standard message signature; it is not a ring signature or stealth address.

For a privacy-preserving version, use a dedicated npub/address per context, avoid PII, and add commit-and-reveal credentials. That is future work.

## 5. Attestation limitations

- No revocation: a false or outdated attestation remains published. A future version needs revocation events (e.g. NIP-09 deletion is not sufficient; relays may ignore it) and verifier policy.
- No expiry (only the identity event's NIP-40 expiration is checked).
- No schema registry or semantic validation: `membership`, `merchant`, `skill`, `vouch` are labels, not standardized claims.
- No reputation score or transitive trust; an app must decide which issuers to trust.
- `claim` is free text (max 512 chars), so it is not machine-verifiable.
- The issuer identity must be fetched separately; an offline verifier with only the attestation event can check the BCH signature and signatures but cannot prove the issuer's npub↔wallet binding without the issuer event.
- W3C VC compatibility is conceptual, not implemented.

## 6. Authentication limitations

- The demo verifier and holder run in the same page for convenience; the protocol is designed for separate devices, but a production deployment must implement transport, session cookies/tokens, CSRF protection and server-side nonce storage.
- The challenge `domain` is a string, not a TLS-verified origin; a phishing app can claim any domain. Users/apps must verify the actual origin and TLS.
- Replay protection depends on the verifier persisting consumed nonces. The browser demo persists up to 200 in `localStorage`; a production service must use a durable, atomic store.
- Clock skew beyond ±5 minutes causes false rejections/acceptance; use NTP/trusted time.
- No rate limiting, device binding, or step-up authentication.
- The auth event kind 22242 is NIP-42-shaped but uses an app-specific `domain` tag; it is not a substitute for relay AUTH and is never published.

## 7. Relay and discovery limitations

- Public relays are independent and can be down, slow, rate-limiting, or authenticated. `relay.damus.io` timed out during one test while `relay.primal.net` accepted; the test report records actual results.
- NIP-01 only guarantees indexing of single-letter tags. The canonical address tag is `b`; `#bch` filters are not reliable. This was discovered during the public-relay test and fixed.
- Relays may implement NIP-33 replacement differently or retain history; the app shows all candidates but does not enforce a single canonical event across relays.
- There is no relay discovery protocol integration (NIP-65 outbox model) or redundancy policy beyond a configurable list.
- No NIP-42 AUTH support for paid/private relays.
- No event deletion/expiration cleanup guarantee.
- The local relay used in tests is intentionally minimal and not hardened; it is for testing only.

## 8. Browser and operational limitations

- Single-tab demo; no multi-device sync.
- Keys in `localStorage` are not encrypted. A malicious extension/XSS can steal them. CSP reduces but does not eliminate this risk.
- No mobile-native app; responsive web UI only.
- The app requires JavaScript and WebAssembly (libauth secp256k1).
- No i18n, accessibility audit, or formal usability testing. Basic semantic HTML, focus styles and reduced-motion support are present.
- No automated dependency vulnerability scanning in this workspace.
- The build includes an unminified ~950 KB bundle; performance is acceptable for a demo but could be reduced with code splitting/minification.
- Screenshots and test evidence were produced with headless Chromium; visual differences in other browsers are possible.

## 9. Cryptographic and standards caveats

- No third-party security audit or formal verification.
- The BCH signed-message format has ecosystem variance (some libraries omit the compact-size magic prefix or use different encodings). The spec and test vector pin the Bitcoin Core/Electron Cash convention.
- DER ECDSA verification normalizes S; a strict low-S policy is recommended for new protocols but this PoC relies on libauth's normalization.
- The identity binding is not a registered DID method or a W3C VC. Mapping to DIDs/VCs is discussed but not implemented.
- The `bchnostr:v1:` identifier is application-specific; it is not a global standard.
- Key generation relies on the browser CSPRNG; a compromised RNG breaks everything.
- SHA-256 collision resistance and secp256k1/BIP-340 security are assumed.

## 10. What would make this production-ready

1. External security review of the binding format, auth flow and attestation model.
2. Encrypted key vault + hardware wallet/CashConnect signing; no plaintext WIF/nsec storage.
3. Rotation/recovery with old-key authorization and a verifier chain rule.
4. Server-side nonce/session store and rate limiting for authentication.
5. Revocation/expiry/schema registry for attestations and a reputation policy.
6. Relay diversity, NIP-42 auth, Tor/private queries, and a privacy-preserving credential design.
7. Standards work: a BIP/NIP for the binding message and tags, and a DID/VC profile.
8. Independent test vectors in multiple languages and a compatibility test suite.
9. Usability testing with real Paytaca/Nostr users, including key backup and lost-key flows.
10. Clear legal/compliance review for attestations and identity claims in relevant jurisdictions.
