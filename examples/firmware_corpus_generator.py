"""Build the labelled firmware corpus.

Synthetic images with known content, so expected findings are known exactly. Generated
by script rather than committed as opaque blobs: a reviewer can read this file and see
precisely what each image contains and why.
"""

import json
import pathlib
import random
import struct

OUT = pathlib.Path(r"c:\Users\e parthasarathy\Music\ECDAT\examples\firmware")
OUT.mkdir(parents=True, exist_ok=True)

# Deterministic filler so the corpus is reproducible byte for byte.
rng = random.Random(20260826)

# --- Real constant tables, from the standards ------------------------------
AES_SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76"
    "ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d83115"
)
AES_SBOX_INV = bytes.fromhex(
    "52096ad53036a538bf40a39e81f3d7fb"
    "7ce339829b2fff87348e4344c4dee9cb"
)
SHA256_K = bytes.fromhex(
    "428a2f9871374491b5c0fbcfe9b5dba5"
    "3956c25b59f111f1923f82a4ab1c5ed5"
)
SHA512_K = bytes.fromhex(
    "428a2f98d728ae227137449123ef65cd" "b5c0fbcfec4d3b2fe9b5dba58189dbbc"
)
SHA1_H = bytes.fromhex("67452301efcdab8998badcfe10325476c3d2e1f0")
MD5_T = bytes.fromhex("d76aa478e8c7b756242070dbc1bdceee" "f57c0faf4787c62a")
OID_RSA = bytes.fromhex("2a864886f70d010101")
OID_ECDSA_SHA256 = bytes.fromhex("2a8648ce3d040302")
OID_P256 = bytes.fromhex("2a8648ce3d030107")


def filler(n: int) -> bytes:
    """Plausible code-like filler: not uniform random, so the entropy hint reads
    'moderate' as real firmware would."""
    return bytes(rng.choice([0x00, 0x08, 0x10, 0x20, 0x48, 0x4B, 0xB5, 0xBD, 0xE7, 0xF7])
                 for _ in range(n))


# ==========================================================================
# 1. A realistic image with genuine cryptography
# ==========================================================================
parts: list[bytes] = []
parts.append(b"\x00" * 32)                      # vector table-ish
parts.append(b"IoT-Gateway firmware v2.4.1\x00")
parts.append(filler(160))
parts.append(b"mbedTLS 3.5.2\x00")              # library banner
parts.append(filler(96))
parts.append(AES_SBOX)                           # constant table -> AES
parts.append(filler(64))
parts.append(AES_SBOX_INV)                       # decryption support
parts.append(filler(128))
parts.append(SHA256_K)                           # constant table -> SHA-256
parts.append(filler(96))
parts.append(OID_RSA)                            # OID -> RSA
parts.append(filler(48))
parts.append(OID_P256)                           # OID -> P-256 curve
parts.append(filler(48))
parts.append(b"mbedtls_ecdsa_sign\x00")          # symbol -> ECDSA
parts.append(filler(64))
parts.append(b"mbedtls_aes_setkey_enc\x00")      # symbol -> AES
parts.append(filler(200))
(OUT / "gateway_v2.bin").write_bytes(b"".join(parts))

# ==========================================================================
# 2. Legacy image with deprecated primitives
# ==========================================================================
parts = []
parts.append(b"\x00" * 16)
parts.append(b"LegacySensor fw 1.0.3\x00")
parts.append(filler(128))
parts.append(MD5_T)                              # -> MD5
parts.append(filler(64))
parts.append(SHA1_H)                             # -> SHA-1
parts.append(filler(96))
parts.append(bytes.fromhex("0e040d01020f0b0803060c0507000904"))  # DES S-box
parts.append(filler(150))
(OUT / "legacy_sensor.bin").write_bytes(b"".join(parts))

# ==========================================================================
# 3. FALSE-SIGNATURE CONTROL
#
# Algorithm names as *text* only, plus a copyright notice and help strings. No
# constant tables, no OIDs, no symbols. Nothing here should exceed the string tier,
# and every string-tier finding must set requires_review.
# ==========================================================================
false_text = (
    b"\x00" * 16
    + b"Copyright (c) 2026 Example Corp. All rights reserved.\x00"
    + b"This product does not implement RSA, AES or SHA-256.\x00"
    + b"Supported ciphers: none. Unsupported: 3DES, DES, MD5, SHA-1.\x00"
    + b"error: unsupported algorithm ECDSA requested by peer\x00"
    + b"config key: crypto.aes.enabled=false\x00"
    + b"help: --algorithm=<RSA|ECDSA|Ed25519> (not available in this build)\x00"
    + b"log: rejecting ChaCha20 handshake\x00"
    + b"/build/src/crypto_stub.c\x00"
    + filler(256)
)
(OUT / "false_signatures.bin").write_bytes(false_text)

# ==========================================================================
# 4. Random bytes: must produce nothing
# ==========================================================================
rng_pure = random.Random(99)
(OUT / "random_noise.bin").write_bytes(
    bytes(rng_pure.randrange(256) for _ in range(8192))
)

# ==========================================================================
# 5. Intel HEX with a real AES S-box, to verify offset translation
# ==========================================================================
def ihex_records(payload: bytes, base: int = 0x08000000) -> bytes:
    lines: list[str] = []
    # Extended linear address record for the upper 16 bits.
    upper = (base >> 16) & 0xFFFF
    data = struct.pack(">H", upper)
    rec = bytes([2, 0, 0, 4]) + data
    lines.append(":" + (rec + bytes([(-sum(rec)) & 0xFF])).hex().upper())

    for off in range(0, len(payload), 16):
        chunk = payload[off : off + 16]
        addr = (base + off) & 0xFFFF
        rec = bytes([len(chunk), (addr >> 8) & 0xFF, addr & 0xFF, 0]) + chunk
        lines.append(":" + (rec + bytes([(-sum(rec)) & 0xFF])).hex().upper())

    lines.append(":00000001FF")
    return ("\n".join(lines) + "\n").encode("ascii")


hex_payload = b"BootROM v1.2.0\x00" + filler(32) + AES_SBOX + filler(32) + SHA256_K
(OUT / "bootrom.hex").write_bytes(ihex_records(hex_payload))

# ==========================================================================
# 6. Mock evidence, for demonstration without shipping a binary
# ==========================================================================
(OUT / "esp32_device.mockfw.json").write_text(
    json.dumps(
        {
            "notice": (
                "Supplied mock evidence for demonstration. NOT derived from analysis "
                "of a real firmware image."
            ),
            "device": "esp32-gateway-01",
            "firmware_version": "3.1.0",
            "evidence": [
                {
                    "algorithm": "ECDSA",
                    "offset": "0x08001a40",
                    "confidence": 0.75,
                    "raw_evidence": "secure boot signature scheme: ECDSA P-256",
                },
                {
                    "algorithm": "AES",
                    "offset": "0x08004000",
                    "confidence": 0.80,
                    "raw_evidence": "flash encryption: AES-256-XTS",
                },
                {
                    "library": "mbedtls",
                    "offset": "0x0800c100",
                    "confidence": 0.70,
                    "raw_evidence": "mbedTLS 3.4.0",
                },
            ],
        },
        indent=2,
    )
    + "\n",
    encoding="utf-8",
)

print("firmware corpus written:")
for p in sorted(OUT.iterdir()):
    print(f"  {p.name:28} {p.stat().st_size:>8} bytes")
