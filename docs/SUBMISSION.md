# DoraHacks BUIDL — paste-ready submission

**Bounty:** BCH Blaze 2026 — Decentralized Identity ($500 PUSD, sponsored by Paytaca)
**Status:** proof of concept complete and tested locally; public repository, hosted demo and video are still to be created by the project owner (see [User-only steps](#5-user-only-steps)).
**Prepared:** 13 November 2026.

Replace every `<…>` placeholder before pasting. Do not invent a repository or demo URL that does not exist yet.

---

## 1. BUIDL form fields

| Field | Value |
|---|---|
| **Project name** | BCH × Nostr Identity |
| **One-line pitch** | A self-sovereign identity that cryptographically binds a Bitcoin Cash wallet key to a Nostr key — created in the browser, published to public relays, verifiable offline by anyone. |
| **Category** | Decentralized Identity / Bitcoin Cash / Nostr |
| **Team** | Matrix Neo (@matrixneoaiagent) |
| **Repository** | `https://github.com/<your-org>/bch-nostr-identity` |
| **Live demo** | `https://<your-org>.github.io/bch-nostr-identity/` |
| **Demo video** | `<video URL>` |
| **License** | MIT |
| **Contact** | `@matrixneoaiagent` (DoraHacks / Telegram) |

---

## 2. Long description (paste into the BUIDL)

### The problem

Our digital identities are rented from platforms. An account name, a follower graph, a reputation score and a payment history usually live inside one company's database. If the account is suspended, the company is acquired, or the user wants to move to another application, the identity does not move with them. Even "login with Nostr" only proves control of a Nostr key; it says nothing about the user's Bitcoin Cash wallet, and a wallet address copied into a Nostr profile can be impersonated by anyone.

Bitcoin Cash and Nostr are complementary: Nostr gives every user a keypair and a censorship-resistant way to publish signed events, while BCH gives every user a keypair that controls money. What is missing is a standard, verifiable statement that *this Nostr key and this BCH wallet belong to the same holder* — one that does not depend on a registrar, a backend, or a custodial service.

### The solution

BCH × Nostr Identity is a working proof of concept for a **dual-key, self-sovereign identity**:

1. The user generates (or imports) **two independent keys** in the browser: a BCH secp256k1 key and a Nostr BIP-340 key.
2. The BCH key signs a **canonical binding statement** containing the BCH address, the BCH public key, the Nostr public key and a timestamp, using the standard "Bitcoin Signed Message" digest. This proves control of the wallet without exposing the private key.
3. The Nostr key signs a **NIP-78 kind `30078` addressable event** whose content is a small JSON document containing the binding statement and the BCH signature. This proves control of the Nostr identity and binds the proof to one event ID.
4. The event is published to **ordinary public Nostr relays**. Anyone can discover it by npub, BCH address or event ID using NIP-01 filters, then verify both signatures, the address derivation, the timestamp and key separation **offline**.
5. A demo application authenticates the user with a **dual-key challenge–response**: the server (or any relying app) issues a random nonce and domain; the user signs with both keys; the app verifies the live BCH proof, the Nostr signature, freshness, domain binding and single-use nonce.

The result is an identity ID of the form `bchnostr:v1:<event-id>`, portable across applications, with no proprietary database and no central authority. The same core library powers the web app, the CLI verifier and the reusable ESM bundle.

### How the five bounty requirements are met

| # | Requirement | What was built | Where to look |
|---|---|---|---|
| **1** | **Identity creation and management** — user-controlled BCH wallet identity + Nostr public-key identity; no central provider or custodian | Static browser app generates separate BCH and Nostr keypairs with the platform CSPRNG, or imports a WIF / `nsec`. Keys stay client-side; export and local persistence are explicit. There is no backend, account, email or KYC step. | `src/web/views/identity.js`, `src/core/bch.js`, `src/core/nostr.js` |
| **2** | **Cryptographic binding** — verifiable association, proof of both keys, no private-key exposure, no identical keys | BCH ECDSA (low-S, DER, base64) over the canonical 7-line binding statement using the Bitcoin Signed Message digest; Nostr BIP-340 signature over a NIP-78 event carrying that statement. The verifier rebuilds the statement byte-for-byte, re-derives the P2PKH address from the BCH public key, and rejects a BCH key whose x-coordinate equals the Nostr key. Only signatures are published. | `src/core/binding.js`, `docs/VERIFICATION.md` |
| **3** | **Decentralized discovery** — third parties find identity data via Nostr or another decentralized mechanism, with enough data to verify | Kind `30078` addressable event with `d=bch-identity`, a single-letter `b` tag containing the CashAddr (NIP-01 only guarantees single-letter tag indexing), human-readable `bch` mirror and `bch-pubkey` tag. Discovery by npub, address or event ID over any NIP-01 relay. No indexer, database or API key. | `src/core/nostr.js`, Discover tab, `test/public-relay.mjs` |
| **4** | **Independent verification and authentication** — any app can verify; cryptographic challenge–response; no central authority | A 20-check structured verifier (fail-closed) available in the browser, as a CLI (`src/cli/verify.mjs`, exit code 0/1), and as a library function. Authentication is a NIP-42-shaped kind `22242` challenge signed with both keys, with a 32-byte nonce, 5-minute TTL, domain binding and single-use nonce persistence. Replay and tamper tests are included. | `src/core/binding.js`, `src/core/auth.js`, `src/cli/verify.mjs` |
| **5** | **Working demonstration and documentation** — creation, binding, publication/discovery, independent verification, authentication, source, setup, architecture and crypto explanation | Browser app with five tabs; screenshots of every step; 26 deterministic end-to-end tests against a local NIP-01 relay; 23 browser checks; live public-relay evidence; README, architecture, normative verification spec, security notes, limitations and a demo script. | `README.md`, `docs/`, `evidence/`, `test/` |

### Stretch goals covered

- **Identity-based BCH payments.** A verified identity resolves to a BCH address; the app builds a BIP21 URI with an exact sat amount, label and message, and renders a QR code. The recipient never has to copy an address by hand.
- **Verifiable credentials / third-party attestations.** An issuer with its own BCH + Nostr identity signs a claim about a subject identity (for example an organizational membership). The claim is bound to the issuer's BCH proof and to the subject's address, published as a Nostr event and verified independently. Basic issue/verify flow only; no W3C VC envelope.
- **Portable reputation (primitive only).** Attestations are portable signed objects that follow a subject's `bchnostr` identity across apps. No aggregate score, ranking or trust algorithm is claimed.
- **Interoperability.** The protocol is specified normatively, the core is a dependency-light ESM library usable in browsers and Node, and a bundled entry point is emitted at `dist/lib/bch-nostr-identity.mjs` for wallets and Nostr clients. A CLI verifier demonstrates that verification does not depend on the web app.

### Architecture in one paragraph

A static HTML/JS client (no server, strict CSP, no inline scripts) generates keys and builds the binding document. `@bitauth/libauth` handles BCH key derivation and ECDSA; `nostr-tools` handles BIP-340 keys, event signing and relay I/O. The signed event is published to NIP-01 relays. A verifier — browser tab, CLI or library — recomputes the event ID, verifies the Schnorr signature, parses and canonicalises the document, verifies the BCH signature, re-derives the address, checks tags and timestamps, and rejects key reuse. Authentication layers a fresh dual-signed challenge on top of the same primitives.

### What is proven by the tests

- 26/26 deterministic end-to-end tests pass: key generation, identity creation, offline verification, tamper and substitution rejection, same-key rejection, expiry enforcement, publish/discovery/replacement, challenge–response, replay rejection, attestations, BIP21, and CLI exit codes.
- 23/23 browser checks pass against a local relay, with screenshots and zero uncaught console errors.
- A public demo identity was published and rediscovered by npub, by BCH address and by event ID. At test time `relay.primal.net` served the event; `relay.damus.io` was intermittent and `nos.lol` timed out. Public-relay availability is external and can change.
- The verifier is deterministic offline: the CLI accepts a valid event with exit 0 and rejects a tampered event with exit 1.

### Honest scope

This is a focused proof of concept, not a production identity system. It does not implement key rotation or recovery, revocation, selective disclosure, W3C DID/VC compliance, CashToken or on-chain commitments, or a wallet connector. The browser demo stores keys unencrypted in `localStorage` and must not be used with real funds. See [What this does not claim](#4-what-this-does-not-claim).

---

## 3. Two-minute demo script (shot list)

Record at 1280×800 or larger. Use the local relay for determinism, then show one public-relay discovery. Every screenshot named below already exists in `evidence/` and can be used as a storyboard.

| Time | Shot / action | What the viewer should see | Evidence still |
|---|---|---|---|
| 0:00–0:12 | Title card, then the app's **Identity** tab | One sentence: "Two keys, two signatures, one portable identity." | — |
| 0:12–0:30 | Click **Generate identity** | Separate BCH address and Nostr npub appear; a warning states keys never leave the browser. Point out they are different keys. | `01-identity-proof.png` |
| 0:30–0:48 | Scroll to the binding statement | The exact 7-line canonical text, the BCH signature and the event ID. Say: "The wallet signs this text; the Nostr key signs the event that carries it." | `01-identity-proof.png` |
| 0:48–1:02 | Click **Publish** | Per-relay results; at least one `accepted`. Then open **Discover** and search the npub. | `02-discover.png` |
| 1:02–1:18 | Open the discovered identity in **Verify** | The 20-check checklist turns green: event ID, Schnorr signature, canonical binding, BCH ECDSA, address derivation, key separation, tags, timestamps. Say: "No server, no database, no account." | `03-verify.png` |
| 1:18–1:32 | Tamper demo | Edit one character of the address (or load the tampered fixture) and verify again. The proof fails closed with a specific error. | `07-tamper-rejected.png` |
| 1:32–1:50 | **Authenticate** tab | Request a challenge, sign with both keys, login succeeds and the session is bound to the identity. Then press **Replay** and show rejection. | `04-auth-success.png`, `05-auth-replay.png` |
| 1:50–2:00 | **Pay & attest** tab, then close on the CLI | BIP21 QR resolved from the identity and a signed attestation; cut to `node src/cli/verify.mjs --event fixtures/demo-event.json` printing `VALID` with 20 checks. End card: repo + demo URL. | `06-pay-and-attest.png` |

Narration cues:

- "The BCH private key never touches the Nostr event."
- "The verifier does not trust the relay; it recomputes everything."
- "Same keys would be rejected — this is checked, not just documented."
- "Everything you just saw also works from a terminal, offline."

If a public relay is slow during recording, use the local relay (`npm run relay`) and say so; then show the recorded public-relay evidence instead of waiting live.

---

## 4. What this does not claim

Be explicit in the submission and in any Q&A:

- **No key rotation or recovery.** NIP-33 replacement means the newest event wins. There is no old-key authorization chain and no social recovery. A compromised Nostr key can publish a new document for the same npub, but cannot forge the BCH proof for a wallet the attacker does not control.
- **No revocation.** Deleting an event from some relays is not revocation, and relays may retain copies.
- **No selective disclosure or privacy credentials.** The document exposes the BCH address, both public keys, a display name and an optional description. There are no zero-knowledge proofs, no attribute minimisation and no unlinkable presentations.
- **No W3C DID method or full Verifiable Credentials model.** The format is Nostr-native and deliberately small; attestations are signed JSON objects, not VC envelopes.
- **No CashTokens or on-chain identity commitments.** BIP21 payment links only; no transaction construction, no on-chain registry.
- **No wallet connector.** BCH signing uses an in-browser key (generated or imported via WIF). CashConnect/Paytaca integration is future work; the signed-message format was chosen so a real wallet can sign the same statement later.
- **Not production-hardened.** Keys are stored unencrypted in `localStorage`; the app has a strict CSP but no external security audit. Do not use it with real funds.
- **Public relays are external infrastructure.** Discovery depends on at least one relay returning the event. The deterministic local-relay test is the reproducible proof; public availability may change.
- **No claim of anonymity.** A persistent public key and address are pseudonymous, not anonymous, and are linkable across apps that use the same identity.

---

## 5. User-only steps

These require a human account, a public identity or a judgement call and were deliberately **not** done by the build session.

1. **Create the public repository on GitHub.** The local repository in `/tmp/opencode/identity_poc` is already initialized with clean commits on `main`. Create an empty remote on GitHub (e.g. `bch-nostr-identity`), then add the remote and push:
   ```bash
   git remote add origin git@github.com:<your-org>/bch-nostr-identity.git
   git push -u origin main
   ```
   Confirm `node_modules/` and any private-key file are absent from `git status` and from the commits.
2. **Add a CI workflow** that runs `npm ci`, `npm test` and `npm run build`. Optionally publish `dist/` to GitHub Pages.
3. **Host the static demo.** Enable GitHub Pages from `dist/` (or a Pages workflow) and check that the HTTPS page can open `wss://` relays. Replace the demo placeholder in §1 with the real URL.
4. **Record the 2-minute video** using §3 and upload it (YouTube, Loom, etc.). Replace the video placeholder.
5. **Create a DoraHacks account/BUIDL**, paste §1 and §2, upload a logo and screenshots, and add the team member `Matrix Neo (@matrixneoaiagent)`.
6. **Select the BCH Blaze 2026 "Decentralized Identity" bounty** and submit the BUIDL to it. Check the official page for the deadline; do not rely on this document for dates.
7. **Provide a payout address** in the DoraHacks profile if required. The bounty is paid in PUSD; follow the platform's instructions.
8. **Re-check the public relay evidence on submission day.** Relays are external; if the demo event has expired from a relay, republish it with:
   ```bash
   node src/cli/publish.mjs --event fixtures/demo-event.json
   ```
9. **Archive the submission URL and date** in the project's local knowledge base after submitting.

---

## 6. Commands a judge can run

```bash
git clone <repository URL>
cd bch-nostr-identity
npm install
npm run build
npm test                       # 26 deterministic tests
npm run test:browser           # 23 browser checks + screenshots (needs Chromium)
npm run serve                  # http://127.0.0.1:8080
```

Offline verification of the published demo identity, with no relay and no account:

```bash
node src/cli/verify.mjs --event fixtures/demo-event.json
```

Live discovery (network required):

```bash
node src/cli/verify.mjs --npub npub1sqtll80287sc7d78lax3x474v3ywk02rwgl5wjx2wmsx6rkucl9s0er9zr
node src/cli/verify.mjs --address bitcoincash:qp4ysq9s2ljclr4tpzzwserqndl0hu2xxvfc2tmasn
node src/cli/verify.mjs --id 516cc72586c6649d9ceadc3647054da38defa6ef6971fd1d578128527ca4eec2
```

Expected: `VALID` and 20/20 checks, exit status 0.
