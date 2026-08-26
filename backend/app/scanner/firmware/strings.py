"""Bounded printable-string extraction from binary content.

The classic `strings(1)` operation, with limits. A firmware image can be tens of
megabytes of mostly non-text, so extraction is capped: an unbounded scan on untrusted
input is a denial-of-service vector, not a thoroughness feature.

Extraction supports metadata detection (version banners, build strings). It is
deliberately *not* used to generate algorithm findings on its own -- that is what the
dataset's string-tier signature does, at a confidence that reflects how weak the
evidence is.
"""

from __future__ import annotations

from dataclasses import dataclass

#: Shortest run of printable bytes treated as a string. Four is the `strings(1)`
#: default; shorter runs are overwhelmingly coincidental in binary data.
MIN_STRING_LENGTH = 4

#: Longest single string retained. A longer run is almost certainly embedded text or a
#: data table rather than a meaningful identifier.
MAX_STRING_LENGTH = 256

#: Cap on strings returned per image, so a text-heavy blob cannot exhaust memory.
MAX_STRINGS = 20_000


@dataclass(frozen=True)
class ExtractedString:
    """One printable run, with the offset where it began."""

    text: str
    offset: int


def extract_strings(
    data: bytes,
    *,
    min_length: int = MIN_STRING_LENGTH,
    max_strings: int = MAX_STRINGS,
) -> list[ExtractedString]:
    """Extract printable ASCII runs with their offsets.

    Truncation is silent to the caller by design -- the cap exists to bound work, and
    the scanner records its own coverage separately. What matters is that the offsets
    returned are correct, because a wrong offset makes a finding unverifiable.
    """
    out: list[ExtractedString] = []
    current: list[str] = []
    start = 0

    for i, byte in enumerate(data):
        if 0x20 <= byte < 0x7F:
            if not current:
                start = i
            current.append(chr(byte))
            if len(current) >= MAX_STRING_LENGTH:
                out.append(ExtractedString("".join(current), start))
                current = []
                if len(out) >= max_strings:
                    return out
            continue

        if len(current) >= min_length:
            out.append(ExtractedString("".join(current), start))
            if len(out) >= max_strings:
                return out
        current = []

    if len(current) >= min_length:
        out.append(ExtractedString("".join(current), start))

    return out


def extract_utf16_strings(
    data: bytes, *, min_length: int = MIN_STRING_LENGTH
) -> list[ExtractedString]:
    """Extract UTF-16LE strings, which appear in firmware built with Windows tooling.

    Handled separately from ASCII because the two interleave badly: a UTF-16 string
    looks like alternating printable bytes and NULs to an ASCII scan, so its content
    would be lost.
    """
    out: list[ExtractedString] = []
    current: list[str] = []
    start = 0

    i = 0
    while i + 1 < len(data):
        lo, hi = data[i], data[i + 1]
        if hi == 0x00 and 0x20 <= lo < 0x7F:
            if not current:
                start = i
            current.append(chr(lo))
            i += 2
            continue

        if len(current) >= min_length:
            out.append(ExtractedString("".join(current), start))
        current = []
        i += 1

    if len(current) >= min_length:
        out.append(ExtractedString("".join(current), start))
    return out
