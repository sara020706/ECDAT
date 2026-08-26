"""Firmware container-format detection and metadata extraction.

Detects the wrapper a firmware image arrives in so offsets can be reported against the
right address space, and pulls out version strings as provenance.

Format detection is by magic bytes, not by extension: a file named ``.bin`` is often an
ELF, and reporting offsets into an ELF as though they were flash addresses would make
every finding unverifiable.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field

from .strings import extract_strings

logger = logging.getLogger(__name__)

#: Magic bytes -> container name.
_MAGIC = {
    b"\x7fELF": "elf",
    b"UBI#": "ubi",
    b"hsqs": "squashfs",
    b"sqsh": "squashfs",
    b"\x1f\x8b": "gzip",
    b"\x42\x5a\x68": "bzip2",
    b"\xfd7zXZ\x00": "xz",
    b"\x04\x22\x4d\x18": "lz4",
    b"\x27\x05\x19\x56": "uimage",
    b"\xd0\x0d\xfe\xed": "dtb",
    b"UF2\n": "uf2",
}

#: ELF machine values worth naming. Recorded as a hint only: the architecture does not
#: change what the cryptographic evidence means, but it helps a reviewer orient.
_ELF_MACHINES = {
    0x28: "arm",
    0xB7: "aarch64",
    0x03: "x86",
    0x3E: "x86_64",
    0xF3: "riscv",
    0x08: "mips",
    0x5E: "xtensa",
}

#: Version-ish strings worth recording as provenance. Deliberately narrow: a broad
#: pattern would match half the strings in an image and the field would stop meaning
#: anything.
_VERSION_PATTERNS = (
    re.compile(r"\b(?:firmware|fw|version|release|build)[ _-]?v?\d+\.\d+(?:\.\d+)?\b", re.I),
    re.compile(r"\bv\d+\.\d+\.\d+(?:-[A-Za-z0-9.]+)?\b"),
    re.compile(r"\b\d+\.\d+\.\d+-(?:dirty|rc\d+|beta\d*|alpha\d*)\b", re.I),
)

#: Cap on version strings recorded per image.
_MAX_VERSIONS = 5


@dataclass(frozen=True)
class FirmwareMetadata:
    """What could be established about an image without interpreting its code."""

    container: str
    """``raw`` when no wrapper was recognised -- the common case for flash dumps."""

    size_bytes: int
    architecture: str | None = None
    version_strings: tuple[tuple[str, int], ...] = field(default_factory=tuple)
    """``(text, offset)`` pairs, in the order found."""

    entropy_hint: str | None = None
    """``high`` suggests compressed or encrypted content, in which case string and
    signature matching will find little and a low yield is expected rather than a bug."""


def detect_format(data: bytes, suffix: str = "") -> FirmwareMetadata:
    """Identify the container and pull out metadata.

    ``suffix`` is consulted only for Intel HEX, which is text and has no magic bytes.
    Everything else is decided by content.
    """
    container = "raw"
    architecture: str | None = None

    for magic, name in _MAGIC.items():
        if data.startswith(magic):
            container = name
            break
    else:
        if suffix == ".hex" and _looks_like_intel_hex(data):
            container = "intel_hex"

    if container == "elf":
        architecture = _elf_architecture(data)

    return FirmwareMetadata(
        container=container,
        size_bytes=len(data),
        architecture=architecture,
        version_strings=_version_strings(data),
        entropy_hint=_entropy_hint(data),
    )


def _elf_architecture(data: bytes) -> str | None:
    """Read ``e_machine`` from an ELF header."""
    if len(data) < 20:
        return None
    little_endian = data[5] == 1
    raw = data[18:20]
    machine = int.from_bytes(raw, "little" if little_endian else "big")
    return _ELF_MACHINES.get(machine)


def _version_strings(data: bytes) -> tuple[tuple[str, int], ...]:
    """Find version-like strings, with their offsets."""
    out: list[tuple[str, int]] = []
    for s in extract_strings(data, min_length=5, max_strings=4000):
        for pattern in _VERSION_PATTERNS:
            m = pattern.search(s.text)
            if m:
                out.append((m.group(0), s.offset + m.start()))
                break
        if len(out) >= _MAX_VERSIONS:
            break
    return tuple(out)


def _entropy_hint(data: bytes, sample: int = 65536) -> str | None:
    """Rough entropy estimate over a sample.

    Not a security measure -- a hint so a reviewer understands why a compressed image
    yielded few findings. A near-uniform byte distribution means signature matching has
    little to work with, which is a property of the input rather than a scanner failure.
    """
    window = data[:sample]
    if len(window) < 1024:
        return None

    counts = [0] * 256
    for b in window:
        counts[b] += 1

    # Proportion of distinct byte values present. Compressed or encrypted data
    # approaches 1.0; code and text sit well below.
    distinct = sum(1 for c in counts if c > 0) / 256.0
    if distinct > 0.95:
        return "high"
    if distinct < 0.35:
        return "low"
    return "moderate"


def _looks_like_intel_hex(data: bytes) -> bool:
    """Intel HEX is text: every record begins with ':' followed by hex digits."""
    head = data[:512].lstrip()
    if not head.startswith(b":"):
        return False
    first_line = head.split(b"\n", 1)[0].strip()
    body = first_line[1:]
    return len(body) >= 10 and all(
        chr(c) in "0123456789abcdefABCDEF\r" for c in body
    )


def parse_intel_hex(data: bytes) -> tuple[bytes, int] | None:
    """Decode Intel HEX to its binary payload and base address.

    Returns ``(payload, base_address)`` so offsets can be reported in the image's own
    address space rather than as positions in the text file -- a reviewer needs the
    address that means something on the device.

    Returns ``None`` when the file is not decodable, so the caller can record a skip
    rather than analyse garbage.
    """
    try:
        text = data.decode("ascii", errors="strict")
    except UnicodeDecodeError:
        return None

    chunks: dict[int, int] = {}
    base = 0
    upper = 0
    saw_data = False

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or not line.startswith(":"):
            continue
        body = line[1:]
        if len(body) < 10 or len(body) % 2 != 0:
            return None
        try:
            raw = bytes.fromhex(body)
        except ValueError:
            return None

        count, addr_hi, addr_lo, rec_type = raw[0], raw[1], raw[2], raw[3]
        payload = raw[4 : 4 + count]
        if len(payload) != count:
            return None

        # Checksum: two's complement of the sum of all preceding bytes.
        if (sum(raw[:-1]) + raw[-1]) & 0xFF != 0:
            return None

        if rec_type == 0x00:  # data
            address = upper + ((addr_hi << 8) | addr_lo)
            for i, byte in enumerate(payload):
                chunks[address + i] = byte
            if not saw_data:
                base = address
                saw_data = True
            base = min(base, address)
        elif rec_type == 0x04 and count == 2:  # extended linear address
            upper = ((payload[0] << 8) | payload[1]) << 16
        elif rec_type == 0x02 and count == 2:  # extended segment address
            upper = ((payload[0] << 8) | payload[1]) << 4
        elif rec_type == 0x01:  # end of file
            break

    if not chunks:
        return None

    lowest, highest = min(chunks), max(chunks)
    span = highest - lowest + 1
    # A sparse image would expand to an enormous buffer; refuse rather than allocate it.
    if span > 64 * 1024 * 1024:
        logger.debug("intel hex span too large: %d bytes", span)
        return None

    out = bytearray(span)
    for addr, byte in chunks.items():
        out[addr - lowest] = byte
    return bytes(out), lowest
