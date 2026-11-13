#!/usr/bin/env python3
"""
High-performance build script for BCH x Nostr Identity 2-Minute Demo Video
Produces:
  1. bch-nostr-identity-demo.mp4 (1920x1080, 30fps, 118s, H.264/AAC, < 50MB)
  2. captions.srt (<=42 chars/line, <=2 lines)
  3. thumbnail.png (1280x720)
"""

import math
import os
import subprocess
import sys
import time
from PIL import Image, ImageDraw, ImageFont

VIDEO_DIR = "/tmp/opencode/identity_poc/video"
EVIDENCE_DIR = "/tmp/opencode/identity_poc/evidence"
OUT_VIDEO = os.path.join(VIDEO_DIR, "bch-nostr-identity-demo.mp4")
OUT_SRT = os.path.join(VIDEO_DIR, "captions.srt")
OUT_THUMBNAIL = os.path.join(VIDEO_DIR, "thumbnail.png")

FONT_BOLD_PATH = "/nix/store/fa2vzgw2pds7gjb9671n9fbphfw65sk3-dejavu-fonts-2.37/share/fonts/truetype/DejaVuSans-Bold.ttf"
FONT_REG_PATH = "/nix/store/fa2vzgw2pds7gjb9671n9fbphfw65sk3-dejavu-fonts-2.37/share/fonts/truetype/DejaVuSans.ttf"
FONT_MONO_PATH = "/nix/store/fa2vzgw2pds7gjb9671n9fbphfw65sk3-dejavu-fonts-2.37/share/fonts/truetype/DejaVuSansMono.ttf"
FONT_MONO_BOLD_PATH = "/nix/store/fa2vzgw2pds7gjb9671n9fbphfw65sk3-dejavu-fonts-2.37/share/fonts/truetype/DejaVuSansMono-Bold.ttf"

FPS = 30
TOTAL_FRAMES = 3540  # 118 seconds at 30 fps

# Pre-load fonts
FONT_HDR_TITLE = ImageFont.truetype(FONT_BOLD_PATH, 22)
FONT_HDR_SUB = ImageFont.truetype(FONT_REG_PATH, 16)
FONT_HDR_BADGE = ImageFont.truetype(FONT_BOLD_PATH, 15)

FONT_C1 = ImageFont.truetype(FONT_BOLD_PATH, 28)
FONT_C2 = ImageFont.truetype(FONT_REG_PATH, 24)
FONT_DISC = ImageFont.truetype(FONT_MONO_PATH, 12)
FONT_URL = ImageFont.truetype(FONT_MONO_PATH, 14)

FONT_MAIN_TITLE = ImageFont.truetype(FONT_BOLD_PATH, 62)
FONT_MAIN_SUB = ImageFont.truetype(FONT_REG_PATH, 28)
FONT_MAIN_BADGE = ImageFont.truetype(FONT_BOLD_PATH, 18)
FONT_P_TITLE = ImageFont.truetype(FONT_BOLD_PATH, 20)
FONT_P_DESC = ImageFont.truetype(FONT_REG_PATH, 16)
FONT_WARN = ImageFont.truetype(FONT_BOLD_PATH, 16)
FONT_WARN_SUB = ImageFont.truetype(FONT_MONO_PATH, 14)

FONT_TERM_TITLE = ImageFont.truetype(FONT_MONO_BOLD_PATH, 14)
FONT_CODE = ImageFont.truetype(FONT_MONO_PATH, 15)
FONT_CODE_BOLD = ImageFont.truetype(FONT_MONO_BOLD_PATH, 15)
FONT_SCOPE_HDR = ImageFont.truetype(FONT_BOLD_PATH, 16)
FONT_SCOPE_TXT = ImageFont.truetype(FONT_REG_PATH, 14)

# Captions definition: (start_sec, end_sec, [line1, line2])
CAPTIONS = [
    (0.5, 5.0, ["BCH x Nostr Identity PoC", "Dual-key self-sovereign identity"]),
    (5.5, 9.5, ["Two keys, two signatures.", "One portable, verifiable identity."]),
    (10.0, 15.5, ["In-browser keypair generation.", "BCH CashAddr plus Nostr npub."]),
    (16.0, 21.5, ["Private keys stay client-side.", "Key separation is strictly enforced."]),
    (22.0, 28.5, ["BCH wallet signs canonical statement", "with Bitcoin Signed Message digest."]),
    (29.0, 35.5, ["Nostr signs kind 30078 event", "carrying the wallet signature proof."]),
    (36.0, 41.5, ["Publish to public Nostr relays", "with searchable #b CashAddr tag."]),
    (42.0, 47.5, ["Discover via public relays", "by npub, address, or event ID."]),
    (48.0, 55.5, ["20-check offline verification:", "recomputes SHA-256 and Schnorr sig."]),
    (56.0, 63.5, ["Verifies BCH ECDSA, re-derives", "CashAddr, and checks timestamps."]),
    (64.0, 69.5, ["Tamper resistance: fail-closed.", "Any mutated field breaks the proof."]),
    (70.0, 75.5, ["Address substitution rejected;", "forged bindings cannot pass."]),
    (76.0, 81.5, ["Dual-key challenge-response auth:", "server issues fresh 32-byte nonce."]),
    (82.0, 87.5, ["Holder signs with both keys.", "Session bound without passwords."]),
    (88.0, 93.5, ["Built-in replay attack protection.", "Single-use nonces and 5-minute TTL."]),
    (94.0, 99.5, ["Replayed challenge is rejected.", "Safe session authorization."]),
    (100.0, 105.5, ["Identity-resolved BIP21 payments", "with automatic QR code generation."]),
    (106.0, 111.5, ["Portable third-party attestations", "signed by verified issuer identities."]),
    (112.0, 115.8, ["Standalone CLI verification:", "20/20 checks pass offline."]),
    (116.0, 117.8, ["Pre-kickoff PoC | Test keys only", "BCH Blaze 2026 | MIT License"]),
]

def format_srt_time(sec):
    h = int(sec // 3600)
    m = int((sec % 3600) // 60)
    s = int(sec % 60)
    ms = int(round((sec - int(sec)) * 1000))
    if ms >= 1000:
        s += 1
        ms = 0
    return f"{h:02d}:{m:02d}:{s:02d},{ms:03d}"

def write_srt():
    lines = []
    for i, (start_sec, end_sec, text_lines) in enumerate(CAPTIONS, 1):
        for t in text_lines:
            assert len(t) <= 42, f"Line exceeds 42 chars: '{t}'"
        assert len(text_lines) <= 2, f"More than 2 lines in entry {i}"
        lines.append(str(i))
        lines.append(f"{format_srt_time(start_sec)} --> {format_srt_time(end_sec)}")
        lines.extend(text_lines)
        lines.append("")
    with open(OUT_SRT, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    print(f"[+] Wrote captions.srt ({len(CAPTIONS)} entries)")

def get_caption_for_frame(frame_idx):
    sec = frame_idx / FPS
    for start_sec, end_sec, text_lines in CAPTIONS:
        if start_sec <= sec <= end_sec:
            return text_lines
    return None

def smoothstep(x):
    x = max(0.0, min(1.0, x))
    return x * x * (3.0 - 2.0 * x)

# Shots configuration
SHOTS = [
    # 0:00 - 0:10 (300 frames)
    (0, 300, "title", {
        "title": "BCH × Nostr Identity",
        "subtitle": "Self-Sovereign Decentralized Identity PoC",
        "badge": "BCH BLAZE 2026 BOUNTY • SPONSORED BY PAYTACA ($500 PUSD)",
        "step_badge": "OVERVIEW",
    }),
    # 0:10 - 0:22 (360 frames) - Step 1: Key Generation
    (300, 360, "screencast", {
        "image": "01-identity-proof.png",
        "step_badge": "[STEP 1/8] KEY GENERATION",
        "y_start": 0,
        "y_end": 580,
        "zoom_start": 1.0,
        "zoom_end": 1.05,
        "url": "http://127.0.0.1:8080/#identity",
    }),
    # 0:22 - 0:36 (420 frames) - Step 2: Canonical Binding & Dual Signatures
    (660, 420, "screencast", {
        "image": "01-identity-proof.png",
        "step_badge": "[STEP 2/8] CANONICAL BINDING & SIGNING",
        "y_start": 550,
        "y_end": 1600,
        "zoom_start": 1.02,
        "zoom_end": 1.08,
        "url": "http://127.0.0.1:8080/#identity",
    }),
    # 0:36 - 0:48 (360 frames) - Step 3: Relay Publication & Discovery
    (1080, 360, "screencast", {
        "image": "02-discover.png",
        "step_badge": "[STEP 3/8] RELAY PUBLISH & DISCOVER",
        "y_start": 0,
        "y_end": 500,
        "zoom_start": 1.0,
        "zoom_end": 1.06,
        "url": "http://127.0.0.1:8080/#discover",
    }),
    # 0:48 - 1:04 (480 frames) - Step 4: 20-Check Offline Verification
    (1440, 480, "screencast", {
        "image": "03-verify.png",
        "step_badge": "[STEP 4/8] 20 OFFLINE VERIFICATION CHECKS",
        "y_start": 0,
        "y_end": 920,
        "zoom_start": 1.0,
        "zoom_end": 1.06,
        "url": "http://127.0.0.1:8080/#verify",
    }),
    # 1:04 - 1:16 (360 frames) - Step 5: Tamper Rejection (Fail-Closed)
    (1920, 360, "screencast", {
        "image": "07-tamper-rejected.png",
        "step_badge": "[STEP 5/8] TAMPER REJECTION (FAIL-CLOSED)",
        "y_start": 100,
        "y_end": 550,
        "zoom_start": 1.04,
        "zoom_end": 1.12,
        "url": "http://127.0.0.1:8080/#verify",
    }),
    # 1:16 - 1:28 (360 frames) - Step 6: Dual-Key Challenge-Response Authentication
    (2280, 360, "screencast", {
        "image": "04-auth-success.png",
        "step_badge": "[STEP 6/8] DUAL-KEY AUTHENTICATION",
        "y_start": 200,
        "y_end": 1400,
        "zoom_start": 1.0,
        "zoom_end": 1.07,
        "url": "http://127.0.0.1:8080/#auth",
    }),
    # 1:28 - 1:40 (360 frames) - Step 7: Replay Protection
    (2640, 360, "screencast", {
        "image": "05-auth-replay.png",
        "step_badge": "[STEP 7/8] REPLAY ATTACK REJECTION",
        "y_start": 400,
        "y_end": 1350,
        "zoom_start": 1.04,
        "zoom_end": 1.12,
        "url": "http://127.0.0.1:8080/#auth",
    }),
    # 1:40 - 1:50 (300 frames) - Step 8: BIP21 Payments & Credential Attestations
    (3000, 300, "screencast", {
        "image": "06-pay-and-attest.png",
        "step_badge": "[STEP 8/8] PAYMENTS & ATTESTATIONS",
        "y_start": 100,
        "y_end": 1050,
        "zoom_start": 1.0,
        "zoom_end": 1.07,
        "url": "http://127.0.0.1:8080/#pay",
    }),
    # 1:50 - 1:58 (240 frames) - CLI Verification & Scope Summary
    (3300, 240, "terminal", {
        "step_badge": "[SUMMARY] OFFLINE CLI VERIFIER & SCOPE",
    }),
]

def make_shot_template(step_text, url_text=None, is_browser=True):
    """Creates a reusable base frame with header and browser chrome."""
    canvas = Image.new("RGB", (1920, 1080), (11, 15, 20))
    draw = ImageDraw.Draw(canvas)

    # Top Header Bar (0 to 64)
    draw.rectangle([(0, 0), (1920, 64)], fill=(8, 12, 16))
    draw.line([(0, 64), (1920, 64)], fill=(0, 229, 163), width=2)

    draw.text((32, 20), "BCH × Nostr Identity", font=FONT_HDR_TITLE, fill=(0, 229, 163))
    draw.text((290, 24), " |  BCH Blaze 2026 Bounty (Sponsored by Paytaca)", font=FONT_HDR_SUB, fill=(139, 148, 158))

    # Right step badge pill
    if step_text:
        badge_w = 400
        bx1 = 1920 - 32 - badge_w
        bx2 = 1920 - 32
        draw.rounded_rectangle([(bx1, 14), (bx2, 50)], radius=6, fill=(16, 24, 34), outline=(40, 60, 85), width=1)
        draw.ellipse([(bx1 + 12, 28), (bx1 + 20, 36)], fill=(0, 229, 163))
        draw.text((bx1 + 30, 23), step_text, font=FONT_HDR_BADGE, fill=(240, 246, 252))

    # Bottom Caption Bar static background (938 to 1080)
    draw.rectangle([(0, 938), (1920, 1080)], fill=(7, 10, 14))
    draw.line([(0, 938), (1920, 938)], fill=(27, 35, 46), width=1)
    draw.text((1350, 1055), "Pre-kickoff PoC • Chipnet/Test Keys • No Funds • No Audit", font=FONT_DISC, fill=(110, 119, 129))

    if is_browser:
        bx1, by1 = 160, 80
        bx2, by2 = 1760, 920
        ch_h = 40
        draw.rounded_rectangle([(bx1, by1), (bx2, by2)], radius=12, fill=(15, 20, 28), outline=(40, 52, 70), width=2)
        draw.rectangle([(bx1, by1), (bx2, by1 + ch_h)], fill=(20, 27, 38))
        draw.line([(bx1, by1 + ch_h), (bx2, by1 + ch_h)], fill=(40, 52, 70), width=1)

        # Dots
        draw.ellipse([(bx1 + 18, by1 + 14), (bx1 + 30, by1 + 26)], fill=(255, 95, 86))
        draw.ellipse([(bx1 + 38, by1 + 14), (bx1 + 50, by1 + 26)], fill=(255, 189, 46))
        draw.ellipse([(bx1 + 58, by1 + 14), (bx1 + 70, by1 + 26)], fill=(39, 201, 63))

        url_str = url_text or "http://127.0.0.1:8080/"
        draw.rounded_rectangle([(bx1 + 100, by1 + 8), (bx1 + 680, by1 + 32)], radius=5, fill=(10, 14, 20), outline=(50, 65, 85), width=1)
        draw.text((bx1 + 115, by1 + 12), "🔒  " + url_str, font=FONT_URL, fill=(160, 180, 205))

    return canvas

def make_title_card_template():
    canvas = make_shot_template("OVERVIEW", is_browser=False)
    draw = ImageDraw.Draw(canvas)

    card_x1, card_y1 = 180, 100
    card_x2, card_y2 = 1740, 900
    draw.rounded_rectangle([(card_x1, card_y1), (card_x2, card_y2)], radius=16, fill=(13, 19, 27), outline=(0, 229, 163), width=2)

    badge = "BCH BLAZE 2026 BOUNTY • SPONSORED BY PAYTACA ($500 PUSD)"
    draw.rounded_rectangle([(card_x1 + 60, card_y1 + 50), (card_x1 + 680, card_y1 + 95)], radius=6, fill=(0, 48, 36), outline=(0, 229, 163), width=2)
    draw.text((card_x1 + 80, card_y1 + 62), badge, font=FONT_MAIN_BADGE, fill=(0, 229, 163))

    draw.text((card_x1 + 60, card_y1 + 120), "BCH × Nostr Identity", font=FONT_MAIN_TITLE, fill=(255, 255, 255))
    draw.text((card_x1 + 62, card_y1 + 200), "Self-Sovereign Decentralized Identity PoC", font=FONT_MAIN_SUB, fill=(121, 192, 255))

    pillars = [
        ("Client-Side Keypairs", "Generates BCH CashAddr + Nostr npub via CSPRNG. Keys stay in browser; strict key separation."),
        ("Canonical Binding", "BCH ECDSA DER signature over 7-line canonical statement using Bitcoin Signed Message digest."),
        ("Decentralized Discovery", "Published as NIP-78 kind 30078 with single-letter #b tag. Anyone queries relays by npub or address."),
        ("20-Check Offline Verifier", "Independent verification without contacting central authority. Schnorr, ECDSA, address, timestamps."),
    ]

    for idx, (ptitle, pdesc) in enumerate(pillars):
        col = idx % 2
        row = idx // 2
        px = card_x1 + 60 + col * 720
        py = card_y1 + 270 + row * 170

        draw.rounded_rectangle([(px, py), (px + 680, py + 145)], radius=10, fill=(18, 26, 38), outline=(38, 52, 74), width=1)
        draw.rectangle([(px, py + 12), (px + 6, py + 133)], fill=(0, 229, 163))

        draw.text((px + 28, py + 22), ptitle, font=FONT_P_TITLE, fill=(240, 246, 252))

        words = pdesc.split(" ")
        line1, line2 = "", ""
        for w in words:
            if len(line1 + " " + w) <= 48:
                line1 = (line1 + " " + w).strip()
            else:
                line2 = (line2 + " " + w).strip()
        draw.text((px + 28, py + 62), line1, font=FONT_P_DESC, fill=(139, 148, 158))
        if line2:
            draw.text((px + 28, py + 92), line2, font=FONT_P_DESC, fill=(139, 148, 158))

    draw.rounded_rectangle([(card_x1 + 60, card_y1 + 650), (card_x2 - 60, card_y2 - 35)], radius=8, fill=(24, 20, 16), outline=(90, 60, 20), width=1)
    draw.text((card_x1 + 80, card_y1 + 665), "PRE-KICKOFF PROOF OF CONCEPT  •  TEST / CHIPNET KEYS ONLY  •  NO REAL FUNDS  •  NO AUDIT", font=FONT_WARN, fill=(245, 158, 11))
    draw.text((card_x1 + 80, card_y1 + 695), "Honest scope: Implements dual-key binding, offline verification, auth. Does NOT claim rotation, revocation, or tokens.", font=FONT_WARN_SUB, fill=(180, 190, 200))

    return canvas

def make_terminal_card_template():
    canvas = make_shot_template("[SUMMARY] OFFLINE CLI VERIFIER & SCOPE", is_browser=False)
    draw = ImageDraw.Draw(canvas)

    tx1, ty1 = 200, 85
    tx2, ty2 = 1720, 895
    draw.rounded_rectangle([(tx1, ty1), (tx2, ty2)], radius=12, fill=(12, 16, 23), outline=(0, 229, 163), width=2)

    draw.rectangle([(tx1, ty1), (tx2, ty1 + 38)], fill=(18, 24, 34))
    draw.line([(tx1, ty1 + 38), (tx2, ty1 + 38)], fill=(40, 54, 72), width=1)

    draw.ellipse([(tx1 + 18, ty1 + 13), (tx1 + 30, ty1 + 25)], fill=(255, 95, 86))
    draw.ellipse([(tx1 + 38, ty1 + 13), (tx1 + 50, ty1 + 25)], fill=(255, 189, 46))
    draw.ellipse([(tx1 + 58, ty1 + 13), (tx1 + 70, ty1 + 25)], fill=(39, 201, 63))

    draw.text((tx1 + 100, ty1 + 12), "bash - opencode@bch-nostr-identity:~", font=FONT_TERM_TITLE, fill=(139, 148, 158))

    term_lines = [
        ("$ node src/cli/verify.mjs --event fixtures/demo-event.json", (121, 192, 255), True),
        ("", (0,0,0), False),
        ("✓ VALID  BCH x Nostr identity", (0, 229, 163), True),
        ("  identity   bchnostr:v1:516cc72586c6649d9ceadc3647054da38defa6ef6971fd1d578128527ca4eec2", (240, 246, 252), False),
        ("  Nostr      npub1sqtll80287sc7d78lax3x474v3ywk02rwgl5wjx2wmsx6rkucl9s0er9zr", (240, 246, 252), False),
        ("  BCH        bitcoincash:qp4ysq9s2ljclr4tpzzwserqndl0hu2xxvfc2tmasn", (240, 246, 252), False),
        ("  network    mainnet", (139, 148, 158), False),
        ("  created    2026-11-13T18:29:18.000Z", (139, 148, 158), False),
        ("", (0,0,0), False),
        ("  ✓ NIP-78 identity event (kind 30078)          — kind 30078", (0, 229, 163), False),
        ("  ✓ Nostr event ID matches SHA-256 commitment   — 516cc72586...4eec2", (0, 229, 163), False),
        ("  ✓ Nostr Schnorr signature verifies            — BIP-340 signature valid", (0, 229, 163), False),
        ("  ✓ Binding message is canonical                — 325 bytes byte-exact", (0, 229, 163), False),
        ("  ✓ BCH ECDSA signature verifies over binding   — Bitcoin Signed Message", (0, 229, 163), False),
        ("  ✓ P2PKH address derived from BCH public key   — bitcoincash:qp4ysq...masn", (0, 229, 163), False),
        ("  ✓ BCH and Nostr keys are distinct             — Independent key material", (0, 229, 163), False),
        ("  ✓ Discovery tags match the signed document    — b + bch + bch-pubkey", (0, 229, 163), False),
        ("  ... [20/20 checks passed offline. Zero network calls.]", (0, 229, 163), True),
    ]

    cur_y = ty1 + 55
    for text, color, is_bold in term_lines:
        f = FONT_CODE_BOLD if is_bold else FONT_CODE
        draw.text((tx1 + 35, cur_y), text, font=f, fill=color)
        cur_y += 24

    draw.rounded_rectangle([(tx1 + 30, ty1 + 540), (tx2 - 30, ty2 - 25)], radius=8, fill=(18, 25, 36), outline=(50, 70, 95), width=1)
    draw.text((tx1 + 50, ty1 + 555), "VERIFIED RESULTS & HONEST SCOPE DECLARATION:", font=FONT_SCOPE_HDR, fill=(245, 158, 11))
    draw.text((tx1 + 50, ty1 + 590), "• 26/26 deterministic E2E tests pass (local NIP-01 relay).", font=FONT_SCOPE_TXT, fill=(240, 246, 252))
    draw.text((tx1 + 50, ty1 + 618), "• 23/23 browser checks pass (Playwright Chromium, zero uncaught errors).", font=FONT_SCOPE_TXT, fill=(240, 246, 252))
    draw.text((tx1 + 50, ty1 + 646), "• Public relay discovery verified on relay.primal.net & relay.damus.io.", font=FONT_SCOPE_TXT, fill=(240, 246, 252))
    draw.text((tx1 + 50, ty1 + 674), "• HONEST LIMITATIONS: Pre-kickoff PoC. No key rotation, revocation, selective disclosure, or CashTokens.", font=FONT_SCOPE_TXT, fill=(245, 158, 11))

    return canvas

def draw_caption_and_progress(canvas, abs_frame):
    draw = ImageDraw.Draw(canvas)

    # Render timed caption
    caption_lines = get_caption_for_frame(abs_frame)
    if caption_lines:
        if len(caption_lines) == 1:
            bbox = FONT_C1.getbbox(caption_lines[0])
            cx = (1920 - (bbox[2] - bbox[0])) // 2
            draw.text((cx, 975), caption_lines[0], font=FONT_C1, fill=(255, 255, 255))
        elif len(caption_lines) == 2:
            bbox1 = FONT_C1.getbbox(caption_lines[0])
            cx1 = (1920 - (bbox1[2] - bbox1[0])) // 2
            draw.text((cx1, 955), caption_lines[0], font=FONT_C1, fill=(255, 255, 255))

            bbox2 = FONT_C2.getbbox(caption_lines[1])
            cx2 = (1920 - (bbox2[2] - bbox2[0])) // 2
            draw.text((cx2, 995), caption_lines[1], font=FONT_C2, fill=(121, 192, 255))

    # Bottom Progress Bar
    prog_pct = min(1.0, abs_frame / TOTAL_FRAMES)
    bar_w = int(1920 * prog_pct)
    draw.rectangle([(0, 1076), (1920, 1080)], fill=(20, 27, 36))
    if bar_w > 0:
        draw.rectangle([(0, 1076), (bar_w, 1080)], fill=(0, 229, 163))

def main():
    print("[*] Generating captions.srt...")
    write_srt()

    print("[*] Preloading screenshot evidence...")
    loaded_images = {}
    for img_name in [
        "01-identity-proof.png",
        "02-discover.png",
        "03-verify.png",
        "04-auth-success.png",
        "05-auth-replay.png",
        "06-pay-and-attest.png",
        "07-tamper-rejected.png",
        "08-public-discovery.png",
        "09-public-verification.png",
    ]:
        path = os.path.join(EVIDENCE_DIR, img_name)
        loaded_images[img_name] = Image.open(path).convert("RGB")

    print("[*] Pre-rendering templates...")
    title_template = make_title_card_template()
    terminal_template = make_terminal_card_template()

    # Pre-render templates for screencast shots
    shot_templates = {}
    for idx, (start_f, dur_f, shot_type, shot_data) in enumerate(SHOTS):
        if shot_type == "screencast":
            shot_templates[idx] = make_shot_template(shot_data["step_badge"], shot_data.get("url"))

    # Launch ffmpeg process
    ffmpeg_cmd = [
        "ffmpeg", "-y",
        "-f", "rawvideo",
        "-pixel_format", "rgb24",
        "-video_size", "1920x1080",
        "-framerate", str(FPS),
        "-i", "-",
        "-f", "lavfi", "-i", "anullsrc=channel_layout=stereo:sample_rate=44100",
        "-c:v", "libx264",
        "-preset", "fast",
        "-crf", "20",
        "-pix_fmt", "yuv420p",
        "-c:a", "aac",
        "-b:a", "128k",
        "-t", "118",
        OUT_VIDEO
    ]

    print(f"[*] Starting FFmpeg pipeline to {OUT_VIDEO}...")
    proc = subprocess.Popen(
        ffmpeg_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE
    )

    t0 = time.time()
    frames_rendered = 0

    # Viewport coordinates
    bx1, by1 = 160, 80
    bx2, by2 = 1760, 920
    bw = bx2 - bx1
    bh = by2 - by1
    ch_h = 40
    vw = bw - 4
    vh = bh - ch_h - 4
    vx = bx1 + 2
    vy = by1 + ch_h + 2

    try:
        for shot_idx, (start_f, dur_f, shot_type, shot_data) in enumerate(SHOTS):
            shot_t0 = time.time()
            for rel_f in range(dur_f):
                abs_f = start_f + rel_f

                if shot_type == "title":
                    frame = title_template.copy()
                    draw_caption_and_progress(frame, abs_f)
                elif shot_type == "terminal":
                    frame = terminal_template.copy()
                    draw_caption_and_progress(frame, abs_f)
                elif shot_type == "screencast":
                    frame = shot_templates[shot_idx].copy()

                    img_name = shot_data["image"]
                    src_img = loaded_images[img_name]

                    p = rel_f / dur_f
                    sp = smoothstep(p)

                    y_start = shot_data["y_start"]
                    y_end = shot_data["y_end"]
                    cur_y = y_start + (y_end - y_start) * sp

                    z_start = shot_data.get("zoom_start", 1.0)
                    z_end = shot_data.get("zoom_end", 1.0)
                    cur_zoom = z_start + (z_end - z_start) * sp

                    crop_w = int(1440 / cur_zoom)
                    crop_h = int((vh / vw) * crop_w)
                    crop_x = int((1440 - crop_w) / 2)
                    crop_y = int(cur_y)

                    crop_x = max(0, min(src_img.width - crop_w, crop_x))
                    crop_y = max(0, min(src_img.height - crop_h, crop_y))
                    crop_w = min(crop_w, src_img.width - crop_x)
                    crop_h = min(crop_h, src_img.height - crop_y)

                    cropped = src_img.crop((crop_x, crop_y, crop_x + crop_w, crop_y + crop_h))
                    scaled = cropped.resize((vw, vh), Image.BILINEAR)

                    frame.paste(scaled, (vx, vy))
                    draw_caption_and_progress(frame, abs_f)
                else:
                    raise ValueError(f"Unknown shot type: {shot_type}")

                proc.stdin.write(frame.tobytes())
                frames_rendered += 1

                if frames_rendered % 300 == 0:
                    pct = (frames_rendered / TOTAL_FRAMES) * 100
                    elapsed = time.time() - t0
                    fps_calc = frames_rendered / elapsed if elapsed > 0 else 0
                    print(f"    Rendered frame {frames_rendered}/{TOTAL_FRAMES} ({pct:.1f}%) @ {fps_calc:.1f} fps")

            shot_el = time.time() - shot_t0
            print(f"[+] Finished Shot {shot_idx+1}/{len(SHOTS)} ({shot_type}) in {shot_el:.1f}s")

    finally:
        proc.stdin.close()
        stderr_output = proc.stderr.read().decode("utf-8", errors="replace")
        proc.wait()

    if proc.returncode != 0:
        print("[!] FFmpeg Error:\n", stderr_output)
        sys.exit(proc.returncode)

    total_time = time.time() - t0
    file_size_bytes = os.path.getsize(OUT_VIDEO)
    file_size_mb = file_size_bytes / (1024 * 1024)

    print("\n" + "="*60)
    print("SUCCESSFULLY GENERATED DEMO VIDEO!")
    print(f"Output Video:  {OUT_VIDEO}")
    print(f"Frames:        {frames_rendered}")
    print(f"Duration:      {frames_rendered / FPS:.2f} s")
    print(f"File Size:     {file_size_mb:.2f} MB")
    print(f"Encoding Time: {total_time:.1f} s")
    print("="*60)

if __name__ == "__main__":
    main()
