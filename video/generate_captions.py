import re

captions = [
    (
        "00:00:00,500", "00:00:05,000",
        ["BCH x Nostr Identity PoC", "Dual-key self-sovereign identity"]
    ),
    (
        "00:00:05,500", "00:00:09,500",
        ["Two keys, two signatures.", "One portable, verifiable identity."]
    ),
    (
        "00:00:10,000", "00:00:15,500",
        ["In-browser keypair generation.", "BCH CashAddr plus Nostr npub."]
    ),
    (
        "00:00:16,000", "00:00:21,500",
        ["Private keys stay client-side.", "Key separation is strictly enforced."]
    ),
    (
        "00:00:22,000", "00:00:28,500",
        ["BCH wallet signs canonical statement", "with Bitcoin Signed Message digest."]
    ),
    (
        "00:00:29,000", "00:00:35,500",
        ["Nostr signs kind 30078 event", "carrying the wallet signature proof."]
    ),
    (
        "00:00:36,000", "00:00:41,500",
        ["Publish to public Nostr relays", "with searchable #b CashAddr tag."]
    ),
    (
        "00:00:42,000", "00:00:47,500",
        ["Discover via public relays", "by npub, address, or event ID."]
    ),
    (
        "00:00:48,000", "00:00:55,500",
        ["20-check offline verification:", "recomputes SHA-256 and Schnorr sig."]
    ),
    (
        "00:00:56,000", "00:01:03,500",
        ["Verifies BCH ECDSA, re-derives", "CashAddr, and checks timestamps."]
    ),
    (
        "00:01:04,000", "00:01:09,500",
        ["Tamper resistance: fail-closed.", "Any mutated field breaks the proof."]
    ),
    (
        "00:01:10,000", "00:01:15,500",
        ["Address substitution rejected;", "forged bindings cannot pass."]
    ),
    (
        "00:01:16,000", "00:01:21,500",
        ["Dual-key challenge-response auth:", "server issues fresh 32-byte nonce."]
    ),
    (
        "00:01:22,000", "00:01:27,500",
        ["Holder signs with both keys.", "Session bound without passwords."]
    ),
    (
        "00:01:28,000", "00:01:33,500",
        ["Built-in replay attack protection.", "Single-use nonces and 5-minute TTL."]
    ),
    (
        "00:01:34,000", "00:01:39,500",
        ["Replayed challenge is rejected.", "Safe session authorization."]
    ),
    (
        "00:01:40,000", "00:01:45,500",
        ["Identity-resolved BIP21 payments", "with automatic QR code generation."]
    ),
    (
        "00:01:46,000", "00:01:51,500",
        ["Portable third-party attestations", "signed by verified issuer identities."]
    ),
    (
        "00:01:52,000", "00:01:55,800",
        ["Standalone CLI verification:", "20/20 checks pass offline."]
    ),
    (
        "00:01:56,000", "00:01:57,800",
        ["Pre-kickoff PoC | Test keys only", "BCH Blaze 2026 | MIT License"]
    ),
]

srt_lines = []
for i, (start, end, lines) in enumerate(captions, 1):
    assert len(lines) <= 2, f"Entry {i} has > 2 lines: {len(lines)}"
    for line in lines:
        assert len(line) <= 42, f"Line exceeds 42 chars ({len(line)}): '{line}'"
    srt_lines.append(str(i))
    srt_lines.append(f"{start} --> {end}")
    srt_lines.extend(lines)
    srt_lines.append("")

srt_content = "\n".join(srt_lines) + "\n"

with open("/tmp/opencode/identity_poc/video/captions.srt", "w", encoding="utf-8") as f:
    f.write(srt_content)

print(f"Successfully generated captions.srt with {len(captions)} entries.")
for i, (start, end, lines) in enumerate(captions, 1):
    for l in lines:
        print(f"[{i:02d}] ({len(l):02d}c) {l}")
