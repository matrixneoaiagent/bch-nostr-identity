# BCH × Nostr Identity — Demo Video & Documentation

This directory contains the production assets for the 2-minute demonstration video of the **BCH × Nostr Identity** proof of concept, prepared for the **BCH Blaze 2026 “Decentralized Identity” bounty** (sponsored by [Paytaca](https://www.paytaca.com/)).

Status: **pre-kickoff proof of concept, not submitted, not published**. All keys shown are disposable test/Chipnet keys with zero funds.

---

## 1. Deliverables Summary

| Asset | File | Specifications | Status |
|---|---|---|---|
| **Demo Video** | `bch-nostr-identity-demo.mp4` | 1920×1080, 30 fps, 118.0 s, H.264/AAC, 24.33 MB | ✅ Verified |
| **Timed Captions** | `captions.srt` | SubRip format, 20 entries, ≤42 chars/line, ≤2 lines | ✅ Verified |
| **Video Thumbnail** | `thumbnail.png` | 1280×720 PNG, 178 KB | ✅ Verified |
| **Documentation** | `README.md` | Complete shot list, commands, ffprobe verification, evidence mapping | ✅ Complete |
| **Build Script** | `build_video.py` | Python 3 + Pillow + FFmpeg automated pipeline | ✅ Reproducible |

---

## 2. What the Video Shows

The demo video is an end-to-end, 118-second captioned walkthrough demonstrating how Bitcoin Cash and Nostr can be cryptographically bound into a self-sovereign, decentralized identity without any central server, registrar, or custodial intermediary.

The video walks through the complete protocol lifecycle:
1. **Title & Overview:** Introducing the dual-key self-sovereign identity model.
2. **In-Browser Key Generation:** Creating independent BCH secp256k1 and Nostr BIP-340 keypairs locally using the platform CSPRNG.
3. **Canonical Binding & Signing:** Generating the 7-line canonical commitment signed by the BCH key with the Bitcoin Signed Message digest, embedded in a NIP-78 event signed by Nostr.
4. **Relay Publication & Discovery:** Publishing kind 30078 events with single-letter `#b` CashAddr tags, and discovering them across relays by npub, address, or event ID.
5. **20-Check Offline Verification:** Running the structured, fail-closed verifier that recomputes SHA-256 event IDs, Schnorr signatures, BCH ECDSA DER signatures, address derivation, and key separation offline.
6. **Tamper Resistance:** Modifying a single character of the address or signature, showing immediate fail-closed rejection.
7. **Dual-Key Authentication:** Real-time challenge–response auth with 32-byte server nonces and domain binding.
8. **Replay Protection:** Proving that replayed nonces are rejected.
9. **Identity Payments & Attestations (Stretch Goals):** Resolving CashAddr into BIP21 QR payment requests and issuing portable signed credentials.
10. **Terminal Verification & Honest Scope:** Independent CLI verifier (`src/cli/verify.mjs`) passing 20/20 checks with zero network dependency, concluding with the project's honest scope declaration.

---

## 3. Shot List with Timestamps & Captions

Total Duration: **118.00 seconds** (3,540 frames @ 30 fps).

| Time | Shot / Action | Visual Content & Ken Burns Motion | Evidence Still | Burned-In Captions |
|---|---|---|---|---|
| **00:00–00:10** (10s) | **Title Card & Overview** | Intro card with bounty branding, core value proposition, key architecture pillars, and honest scope notice. Gentle Ken Burns zoom. | — | `BCH x Nostr Identity PoC` / `Dual-key self-sovereign identity`<br>`Two keys, two signatures.` / `One portable, verifiable identity.` |
| **00:10–00:22** (12s) | **Step 1: Key Generation** | Browser chrome displaying the **Identity** tab. Smooth downward pan across generated BCH address (`bitcoincash:qz...`) and Nostr npub. Highlights client-side generation and strict key separation. | `01-identity-proof.png` | `In-browser keypair generation.` / `BCH CashAddr plus Nostr npub.`<br>`Private keys stay client-side.` / `Key separation is strictly enforced.` |
| **00:22–00:36** (14s) | **Step 2: Canonical Binding** | Slow pan down to the 7-line canonical text, BCH DER signature, and NIP-78 event JSON preview. Explains dual-signature commitment. | `01-identity-proof.png` | `BCH wallet signs canonical statement` / `with Bitcoin Signed Message digest.`<br>`Nostr signs kind 30078 event` / `carrying the wallet signature proof.` |
| **00:36–00:48** (12s) | **Step 3: Relay Publish & Discover** | Pan across relay connection status (`accepted`) and **Discover** tab lookup by npub and CashAddr `#b` index. | `02-discover.png`<br>`08-public-discovery.png` | `Publish to public Nostr relays` / `with searchable #b CashAddr tag.`<br>`Discover via public relays` / `by npub, address, or event ID.` |
| **00:48–01:04** (16s) | **Step 4: 20-Check Offline Verification** | Ken Burns scroll through all 20 green checkmarks in the **Verify** tab, recomputing SHA-256, Schnorr, ECDSA, CashAddr derivation, and key separation. | `03-verify.png`<br>`09-public-verification.png` | `20-check offline verification:` / `recomputes SHA-256 and Schnorr sig.`<br>`Verifies BCH ECDSA, re-derives` / `CashAddr, and checks timestamps.` |
| **01:04–01:16** (12s) | **Step 5: Tamper Rejection** | Focused zoom on the red tamper rejection banner: mutating a single character invalidates the ECDSA proof, failing closed. | `07-tamper-rejected.png` | `Tamper resistance: fail-closed.` / `Any mutated field breaks the proof.`<br>`Address substitution rejected;` / `forged bindings cannot pass.` |
| **01:16–01:28** (12s) | **Step 6: Dual-Key Authentication** | Scroll through the **Authenticate** tab: server generates 32-byte nonce, holder signs with both BCH and Nostr keys, successful session login. | `04-auth-success.png` | `Dual-key challenge-response auth:` / `server issues fresh 32-byte nonce.`<br>`Holder signs with both keys.` / `Session bound without passwords.` |
| **01:28–01:40** (12s) | **Step 7: Replay Protection** | Zoom into the "REPLAY REJECTED" error when the same challenge is presented a second time. Nonce consumed check. | `05-auth-replay.png` | `Built-in replay attack protection.` / `Single-use nonces and 5-minute TTL.`<br>`Replayed challenge is rejected.` / `Safe session authorization.` |
| **01:40–01:50** (10s) | **Step 8: Payments & Attestations** | Pan across identity-resolved BIP21 QR payment generation and third-party signed membership credentials. | `06-pay-and-attest.png` | `Identity-resolved BIP21 payments` / `with automatic QR code generation.`<br>`Portable third-party attestations` / `signed by verified issuer identities.` |
| **01:50–01:58** (8s) | **Step 9: CLI Verifier & Scope Summary** | High-contrast terminal display showing `node src/cli/verify.mjs` passing 20/20 checks with zero network requests, followed by the honest scope summary. | `fixtures/demo-event.json`<br>`evidence/browser-report.json` | `Standalone CLI verification:` / `20/20 checks pass offline.`<br>`Pre-kickoff PoC \| Test keys only` / `BCH Blaze 2026 \| MIT License` |

---

## 4. Claims and Evidence Mapping

Every claim made in the video and captions is backed by reproducible evidence in `../evidence/` and `../test/`:

| Video Claim | Backing Evidence File | Description of Proof |
|---|---|---|
| **Separate in-browser BCH and Nostr keypairs** | `01-identity-proof.png`<br>`browser-report.json`<br>`e2e-report.json` | E2E test `generates distinct BCH and Nostr keys; WIF/nsec round-trip` passes. Key separation explicitly verified. |
| **Canonical 7-line binding statement signed with BSM** | `01-identity-proof.png`<br>`fixtures/demo-event.json`<br>`docs/VERIFICATION.md` §3 Step 6 | E2E test `rejects a binding message that no longer round-trips`. Format is byte-exact LF-delimited. |
| **NIP-78 kind 30078 event published to relays** | `02-discover.png`<br>`public-relay-publish.json`<br>`public-relay-per-relay.log` | Event `516cc72586...` published to `relay.primal.net` and `relay.damus.io`. |
| **Discovery by npub, CashAddr, and event ID** | `02-discover.png`<br>`08-public-discovery.png`<br>`public-discovery-by-npub.log`<br>`public-discovery-by-address.log`<br>`public-discovery-by-id.log` | Browser UI and CLI both query relays via `#b` single-letter tag and recover the exact identity event. |
| **20 offline verification checks pass** | `03-verify.png`<br>`09-public-verification.png`<br>`browser-report.json` | 23/23 browser checks pass with zero uncaught console errors; 20/20 green items shown in UI. |
| **Tamper resistance & fail-closed rejection** | `07-tamper-rejected.png`<br>`e2e-report.json` | E2E tests `rejects a BCH signature tampered after re-signing...`, `rejects an address swapped into the document`. |
| **Dual-key challenge-response authentication** | `04-auth-success.png`<br>`e2e-report.json` | E2E test `dual-key authentication succeeds with valid challenge response`. |
| **Replay attack rejection** | `05-auth-replay.png`<br>`e2e-report.json` | E2E test `rejects replay of a previously verified authentication challenge`. |
| **BIP21 payment URI and signed attestations** | `06-pay-and-attest.png`<br>`e2e-report.json` | E2E tests `builds BIP21 payment URI with amount and message`, `issues and verifies third-party credential attestation`. |
| **Terminal CLI verifier operates offline** | `fixtures/demo-event.json`<br>`src/cli/verify.mjs` | `node src/cli/verify.mjs --event fixtures/demo-event.json` exits with code 0 and logs `✓ VALID`. |

---

## 5. Exact FFmpeg and Build Commands Used

The entire video was compiled deterministically from raw screenshots and vector typography using Python 3 (Pillow) and FFmpeg under Nix:

```bash
nix-shell -p ffmpeg python3 python3Packages.pillow --run "python3 /tmp/opencode/identity_poc/video/build_video.py"
```

### Underlying FFmpeg Encoding Pipeline:
```bash
ffmpeg -y \
  -f rawvideo \
  -pixel_format rgb24 \
  -video_size 1920x1080 \
  -framerate 30 \
  -i - \
  -f lavfi -i anullsrc=channel_layout=stereo:sample_rate=44100 \
  -c:v libx264 \
  -preset fast \
  -crf 20 \
  -pix_fmt yuv420p \
  -c:a aac \
  -b:a 128k \
  -t 118 \
  /tmp/opencode/identity_poc/video/bch-nostr-identity-demo.mp4
```

---

## 6. Technical Verification & ffprobe Output

The output video was verified with `ffprobe` to ensure compliance with all submission constraints:

```bash
nix-shell -p ffmpeg --run "ffprobe -v error -show_format -show_streams /tmp/opencode/identity_poc/video/bch-nostr-identity-demo.mp4"
```

### Verified Metrics:
- **Resolution:** 1920 × 1080 (Full HD, 16:9 widescreen)
- **Frame Rate:** 30.0 fps progressive (`r_frame_rate=30/1`, `avg_frame_rate=30/1`)
- **Total Frames:** 3,540 frames
- **Exact Duration:** **118.000000 seconds** (1 minute 58 seconds; within 100–125 s requirement)
- **Video Codec:** H.264 / AVC High Profile (`avc1.640028`), `pix_fmt=yuv420p`
- **Audio Codec:** AAC (LC) stereo 44,100 Hz (`mp4a.40.2`)
- **File Size:** **25,508,404 bytes** (~24.33 MB; well under the 50 MB limit)
- **Overall Bitrate:** 1,729 kbps

---

## 7. Honest Scope & Disclaimers

As specified in the hackathon brief and documentation:
1. **Pre-kickoff PoC:** This is an experimental proof of concept created for the BCH Blaze 2026 bounty. It has not been externally audited.
2. **Test Keys Only:** All keys depicted in the video and screenshots are throwaway test keys. Private keys have never controlled real mainnet funds.
3. **What is NOT Claimed:**
   - No key rotation or hierarchical social recovery.
   - No protocol-level revocation (deleting relay events is best-effort).
   - No selective disclosure or zero-knowledge credentials.
   - No CashTokens or on-chain state machine commitments.
   - No hardware wallet / CashConnect connector (uses in-browser keys for this PoC).
