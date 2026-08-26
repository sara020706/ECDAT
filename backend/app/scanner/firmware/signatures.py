"""Signature matching over binary content.

Patterns come from ``knowledge/firmware/signatures.json``, so adding a signature is a
dataset change reviewable alongside the algorithm datasets. This module supplies only
the matching mechanism -- it holds no patterns and no confidence values of its own.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass

from ...knowledge.schema import FirmwareSignature

logger = logging.getLogger(__name__)

#: Matches per signature. A pattern occurring thousands of times in a large image adds
#: no information beyond the first few, and reporting all of them would bury the
#: informative findings. The cap is recorded so truncation is visible, not silent.
MAX_MATCHES_PER_SIGNATURE = 12

#: Bytes of context kept either side of a match, for the evidence excerpt.
_EXCERPT_RADIUS = 24

#: Longest excerpt retained. The evidence model truncates too; this keeps it readable.
_EXCERPT_MAX = 160


@dataclass(frozen=True)
class SignatureMatch:
    """One occurrence of a signature in an image."""

    signature: FirmwareSignature
    offset: int
    matched_text: str
    """The matched bytes, as text where printable and as hex otherwise."""

    excerpt: str
    """Surrounding context, sanitised for storage and display."""

    captured_version: str | None = None
    """A library version, when the signature's regex captured one."""

    algorithm_token: str | None = None
    """The algorithm this match observed. Usually fixed by the signature; taken from
    the match itself for the generic string tier."""


def match_signatures(
    data: bytes, signatures: tuple[FirmwareSignature, ...]
) -> list[SignatureMatch]:
    """Find every signature occurrence in ``data``.

    Returns matches in offset order. A malformed signature is skipped with a log rather
    than raised: one bad dataset entry must not discard a whole image's findings.
    """
    matches: list[SignatureMatch] = []

    for sig in signatures:
        try:
            if sig.pattern_type == "hex":
                matches.extend(_match_hex(data, sig))
            else:
                matches.extend(_match_regex(data, sig))
        except Exception as exc:
            logger.debug("signature %s failed to match: %s", sig.id, exc)

    matches.sort(key=lambda m: (m.offset, m.signature.id))
    return matches


def _match_hex(data: bytes, sig: FirmwareSignature) -> list[SignatureMatch]:
    """Locate a byte sequence. Used for constant tables and DER-encoded OIDs."""
    needle = bytes.fromhex(sig.pattern.replace(" ", ""))
    out: list[SignatureMatch] = []
    start = 0

    while len(out) < MAX_MATCHES_PER_SIGNATURE:
        idx = data.find(needle, start)
        if idx < 0:
            break
        out.append(
            SignatureMatch(
                signature=sig,
                offset=idx,
                matched_text=needle.hex(),
                excerpt=_excerpt(data, idx, len(needle)),
                algorithm_token=sig.algorithm_token,
            )
        )
        # Advance past this match so overlapping self-similar patterns cannot loop.
        start = idx + max(1, len(needle))

    return out


def _match_regex(data: bytes, sig: FirmwareSignature) -> list[SignatureMatch]:
    """Match a text pattern against the image decoded as latin-1.

    latin-1 is used deliberately: it maps every byte to exactly one character, so byte
    offsets and character offsets stay aligned and no byte is lost to a decode error.
    Reporting a wrong offset would make a finding unverifiable.
    """
    text = data.decode("latin-1", errors="replace")
    pattern = re.compile(sig.pattern, re.IGNORECASE)

    out: list[SignatureMatch] = []
    for m in pattern.finditer(text):
        if len(out) >= MAX_MATCHES_PER_SIGNATURE:
            break

        captured_version = None
        if sig.captures_version and m.lastindex:
            captured_version = m.group(1)

        # The generic string tier reports whichever algorithm name it matched, rather
        # than a token fixed by the signature.
        algorithm_token = sig.algorithm_token
        if sig.algorithm_from_capture:
            algorithm_token = (m.group(1) if m.lastindex else m.group(0)).strip()

        out.append(
            SignatureMatch(
                signature=sig,
                offset=m.start(),
                matched_text=m.group(0)[:64],
                excerpt=_excerpt(data, m.start(), len(m.group(0))),
                captured_version=captured_version,
                algorithm_token=algorithm_token,
            )
        )
    return out


def _excerpt(data: bytes, offset: int, length: int) -> str:
    """Context around a match, safe to store and display.

    Non-printable bytes become ``.`` -- the convention used by hex viewers. Control
    characters are removed rather than escaped so the excerpt cannot corrupt a terminal
    or a log line.
    """
    start = max(0, offset - _EXCERPT_RADIUS)
    end = min(len(data), offset + length + _EXCERPT_RADIUS)
    window = data[start:end]

    rendered = "".join(
        chr(b) if 0x20 <= b < 0x7F else "." for b in window
    )
    if len(rendered) > _EXCERPT_MAX:
        rendered = rendered[: _EXCERPT_MAX - 3] + "..."
    return rendered or "<empty>"
