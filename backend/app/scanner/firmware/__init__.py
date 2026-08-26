"""Firmware scanner: static binary evidence -> raw evidence.

**Scope, stated plainly.** This is string, constant-table, OID and identifier matching
over binary content. It is **not** reverse engineering: there is no disassembly, no
control-flow analysis and no emulation. A match indicates that a pattern is *present in
the image*, not that the cryptography is *reachable* or *used*.

The Phase 1 label stands and is attached to every finding:
``Simulated Firmware Cryptographic Evidence Analysis — Phase 1``.

Why the confidence tiers matter
-------------------------------
An AES S-box exists only to serve AES, so finding one is strong evidence an AES
implementation is compiled in. The string ``"AES"`` might be a log message, a help text
or a configuration key the firmware rejects. Presenting both at the same confidence
would be the firmware equivalent of the Stage 2 ``logger.createHash`` defect -- a name
treated as evidence of use.

So tiers come from the dataset, not from this code, and anything at or below 0.55 sets
``requires_review``. What is never done: inventing a key size, a usage role or a protocol
the binary does not state.

Accepted input: raw binary, Intel HEX, and a mock-evidence JSON format for
demonstration. The mock format is labelled ``DetectionMethod.SIMULATED`` so it can never
be mistaken for analysis of a real image.
"""

from __future__ import annotations

import logging
import time
from pathlib import Path

from pydantic import ValidationError

from ...knowledge.loader import KnowledgeBase
from ...knowledge.schema import FirmwareSignature
from ...models.enums import DetectionMethod, SourceType
from ...models.evidence import CryptoEvidence
from ..base import BaseScanner, ScanContext, ScanOutcome
from ..findings import RawFinding
from ..reconcile import dedupe_exact, reconcile
from .metadata import FirmwareMetadata, detect_format, parse_intel_hex
from .signatures import SignatureMatch, match_signatures
from .strings import extract_strings

logger = logging.getLogger(__name__)

__all__ = ["FirmwareScanner"]

#: The contractual honesty label, attached to every firmware finding.
PHASE_1_NOTICE = "Simulated Firmware Cryptographic Evidence Analysis — Phase 1"

#: At or below this confidence, a finding is flagged for human review. A string in a
#: binary is not evidence that an algorithm is used, so the whole string tier lands here.
REVIEW_THRESHOLD = 0.55


#: Field length cap for untrusted values. The evidence model bounds these fields, and a
#: pathological manifest or binary can exceed them -- a 10,000-character package name is
#: not a real package, but it must not be able to abort a scan. Truncating preserves the
#: finding; letting the validation error escape would discard every other finding in the
#: run.
_MAX_FIELD = 240


def _bounded(value: str | None) -> str | None:
    """Truncate an untrusted string to fit the evidence model's field limits."""
    if value is None:
        return None
    if len(value) <= _MAX_FIELD:
        return value
    return value[: _MAX_FIELD - 3] + "..."


_FIRMWARE_EXTENSIONS = frozenset(
    {".bin", ".img", ".fw", ".rom", ".hex", ".elf", ".firmware", ".dfu", ".uf2"}
)

#: Mock evidence for demonstration. A separate extension so it cannot be confused with
#: a real image, and its findings are marked SIMULATED.
_MOCK_EXTENSION = ".mockfw.json"


class FirmwareScanner(BaseScanner):
    """Extracts conservative static evidence from firmware images."""

    name = "firmware"
    supported_languages = ()

    def __init__(self, kb: KnowledgeBase) -> None:
        # The knowledge base supplies the signature *dataset* and, later, algorithm
        # resolution. This scanner performs no classification: it reports which pattern
        # matched, where, and at what confidence the dataset assigns.
        self._signatures: tuple[FirmwareSignature, ...] = kb.firmware_signatures
        self._kb_version = kb.version
        if not self._signatures:
            logger.warning(
                "knowledge base %s carries no firmware signatures; the firmware "
                "scanner will produce no findings",
                kb.version,
            )

    # ------------------------------------------------------------------- public
    def scan(self, ctx: ScanContext) -> ScanOutcome:
        outcome = ScanOutcome()
        started = time.monotonic()

        findings: list[RawFinding] = []
        for path, data in self.iter_files(ctx, _FIRMWARE_EXTENSIONS | {".json"}, outcome):
            rel = self.relative_locator(ctx.root_path, path)

            if path.name.lower().endswith(_MOCK_EXTENSION):
                findings.extend(self._scan_mock(data, rel, outcome))
                continue
            if path.suffix.lower() == ".json":
                # A plain .json that is not mock firmware evidence. Not a candidate.
                outcome.files_examined -= 1
                continue

            findings.extend(self._scan_binary(data, rel, path, outcome))

        reconciled = reconcile(
            dedupe_exact(findings, key=_exact_key),
            identity=_identity,
            sort_key=_sort_key,
            non_transferable=NON_TRANSFERABLE_EXTRA,
        )
        # Per-finding conversion, for the same reason as the other scanners: one
        # malformed finding must not discard the rest of the run.
        for finding in reconciled:
            try:
                outcome.evidence.append(self._to_evidence(finding, ctx))
            except ValidationError as exc:
                logger.debug(
                    "rule %s produced invalid evidence: %s", finding.rule_id, exc
                )
                outcome.errors.append(
                    f"rule {finding.rule_id} produced invalid evidence at "
                    f"{finding.locator[:80]}"
                )

        elapsed = int((time.monotonic() - started) * 1000)
        logger.info(
            "firmware scan complete: %d evidence from %d images in %dms",
            len(outcome.evidence),
            outcome.files_examined,
            elapsed,
        )
        outcome.skip_reasons.setdefault("_duration_ms", elapsed)
        return outcome

    # ------------------------------------------------------------------ binary
    def _scan_binary(
        self, data: bytes, rel: str, path: Path, outcome: ScanOutcome
    ) -> list[RawFinding]:
        if not data:
            outcome.note_skip("empty_image")
            return []

        suffix = path.suffix.lower()
        fmt = detect_format(data, suffix)
        payload = data
        hex_offset_base = 0

        if fmt.container == "intel_hex":
            decoded = parse_intel_hex(data)
            if decoded is None:
                outcome.note_skip("malformed_intel_hex")
                return []
            payload, hex_offset_base = decoded
        elif suffix == ".hex":
            # The extension claims Intel HEX but the content is not recognisable as
            # such. Scanning it as raw bytes would report offsets into the text file,
            # which are meaningless on the device -- and the mismatch is itself a
            # coverage gap a reviewer needs to see rather than a silent fallback.
            outcome.note_skip("malformed_intel_hex")
            return []

        matches = match_signatures(payload, self._signatures)
        strings = extract_strings(payload)

        # String extraction feeds format/version metadata; algorithm findings come from
        # the dataset's signatures, at the confidence the dataset assigns.
        del strings

        return [self._from_signature_match(m, rel, fmt, hex_offset_base) for m in matches]

    def _from_signature_match(
        self,
        m: SignatureMatch,
        rel: str,
        fmt: FirmwareMetadata,
        offset_base: int,
    ) -> RawFinding:
        sig = m.signature
        absolute = offset_base + m.offset

        extra: dict[str, str | int | float | bool | None] = {
            "notice": PHASE_1_NOTICE,
            "offset": f"0x{absolute:x}",
            "offset_decimal": absolute,
            "detection_tier": sig.detection_tier,
            "signature_id": sig.id,
            "signature_rationale": sig.rationale,
            "knowledge_base_version": self._kb_version,
            "analysis_scope": (
                "static pattern match; presence in the image, not confirmed use"
            ),
        }
        extra.update(self._image_provenance(fmt))

        if sig.confidence <= REVIEW_THRESHOLD:
            extra["requires_review"] = True
            extra["review_reason"] = (
                f"detection tier {sig.detection_tier!r} at confidence "
                f"{sig.confidence}: the pattern is present but does not establish that "
                f"the algorithm is implemented or used"
            )

        if m.captured_version:
            extra["library_version_string"] = m.captured_version

        return RawFinding(
            rule_id=f"FW-{sig.detection_tier.upper()}-{sig.id.upper()}",
            locator=f"{rel}:0x{absolute:x}",
            file_path=rel,
            algorithm=m.algorithm_token,
            hash_algorithm=sig.hash_token,
            curve=sig.curve_token,
            library=sig.library_token,
            library_version=m.captured_version,
            # Deliberately never set from a binary match: a pattern does not establish
            # a key length, a usage role or a protocol. Leaving them None is the honest
            # answer and matches the source scanner's rule.
            key_size=None,
            usage=None,
            protocol=None,
            raw_token=m.matched_text,
            raw_evidence=m.excerpt,
            confidence=sig.confidence,
            extra=extra,
        )

    @staticmethod
    def _image_provenance(fmt: FirmwareMetadata) -> dict[str, str | int | bool | None]:
        """Image-level facts worth attaching to every finding from that image.

        A firmware version string names no cryptography, so it is **not** evidence in
        its own right -- ``CryptoEvidence`` requires an algorithm, protocol or library,
        and rightly rejects a row that observes none. But it is exactly what a reviewer
        needs to know *which build* a finding came from, so it travels with the findings
        instead of as a row of its own.
        """
        provenance: dict[str, str | int | bool | None] = {
            "container_format": fmt.container,
            "image_size_bytes": fmt.size_bytes,
        }
        if fmt.architecture:
            provenance["architecture_hint"] = fmt.architecture
        if fmt.entropy_hint:
            provenance["entropy_hint"] = fmt.entropy_hint
            if fmt.entropy_hint == "high":
                provenance["coverage_note"] = (
                    "high entropy suggests compressed or encrypted content; static "
                    "pattern matching sees little of such an image, so a low finding "
                    "count here reflects the input rather than the absence of "
                    "cryptography"
                )
        if fmt.version_strings:
            provenance["firmware_version_string"] = fmt.version_strings[0][0]
        return provenance

    # -------------------------------------------------------------------- mock
    def _scan_mock(self, data: bytes, rel: str, outcome: ScanOutcome) -> list[RawFinding]:
        """Read supplied mock evidence for demonstration.

        Marked ``SIMULATED`` and carrying the Phase 1 notice, so it can never be
        mistaken for analysis of a real image. The format exists so the pipeline can be
        demonstrated without shipping binaries.
        """
        import json

        try:
            payload = json.loads(data.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            logger.debug("mock firmware evidence parse failed for %s: %s", rel, exc)
            outcome.note_skip("malformed_mock_evidence")
            return []

        entries = payload.get("evidence") if isinstance(payload, dict) else None
        if not isinstance(entries, list):
            outcome.note_skip("mock_evidence_missing_entries")
            return []

        device = payload.get("device") if isinstance(payload, dict) else None
        out: list[RawFinding] = []

        for i, item in enumerate(entries):
            if not isinstance(item, dict):
                continue
            token = item.get("algorithm")
            library = item.get("library")
            if not token and not library:
                continue

            offset = item.get("offset")
            confidence = item.get("confidence")
            out.append(
                RawFinding(
                    rule_id="FW-MOCK-EVIDENCE-001",
                    locator=f"{rel}:{offset or f'entry{i}'}",
                    file_path=rel,
                    algorithm=token if isinstance(token, str) else None,
                    library=library if isinstance(library, str) else None,
                    raw_token=token if isinstance(token, str) else None,
                    raw_evidence=str(item.get("raw_evidence") or token or library),
                    confidence=(
                        float(confidence)
                        if isinstance(confidence, int | float)
                        and 0.0 <= float(confidence) <= 1.0
                        else 0.50
                    ),
                    extra={
                        "notice": PHASE_1_NOTICE,
                        "offset": str(offset) if offset else None,
                        "detection_tier": "mock",
                        "device": str(device) if device else None,
                        "knowledge_base_version": self._kb_version,
                        "requires_review": True,
                        "review_reason": (
                            "supplied mock evidence for demonstration; not derived from "
                            "analysis of a real firmware image"
                        ),
                    },
                )
            )
        return out

    # ---------------------------------------------------------------- evidence
    def _to_evidence(self, f: RawFinding, ctx: ScanContext) -> CryptoEvidence:
        is_mock = f.extra.get("detection_tier") == "mock"
        return CryptoEvidence(
            scan_id=ctx.scan_id,
            source_type=SourceType.FIRMWARE,
            locator=_bounded(f.locator) or f.rule_id,
            file_path=_bounded(f.file_path),
            component=ctx.component,
            algorithm=_bounded(f.algorithm),
            hash_algorithm=_bounded(f.hash_algorithm),
            curve=_bounded(f.curve),
            library=_bounded(f.library),
            library_version=_bounded(f.library_version),
            key_size=None,
            usage=None,
            protocol=None,
            detection_method=(
                DetectionMethod.SIMULATED if is_mock else DetectionMethod.BINARY_STRING
            ),
            raw_evidence=f.raw_evidence or f.locator,
            confidence=f.confidence,
            rule_id=f.rule_id,
            extra=f.extra,
        )


# --------------------------------------------------------------------- identity
#: Offsets are bucketed so two patterns for the same algorithm a few bytes apart -- a
#: forward and inverse S-box in the same table, say -- reconcile into one finding rather
#: than appearing as two independent discoveries.
#: ``extra`` keys describing how one specific byte match was found. Never transferable
#: between findings -- see :func:`app.scanner.reconcile.reconcile`. An offset or excerpt
#: copied from a sibling would point at bytes the finding never matched, and a tier or
#: review reason copied from a weaker match would misdescribe how this one was detected.
NON_TRANSFERABLE_EXTRA = frozenset(
    {
        "offset",
        "offset_decimal",
        "signature_id",
        "signature_tier",
        "detection_tier",
        "match_length",
        "excerpt",
        "requires_review",
        "review_reason",
    }
)


def _identity(f: RawFinding) -> tuple[object, ...]:
    """Two findings describe the same fact when they match at the *same* offset.

    Keyed on the exact offset, not a region. An earlier version bucketed offsets to
    0x100 so that two rules covering one structure would merge, but 256 bytes is wide
    enough to span unrelated structures: the ``ecdsa-with-SHA256`` OID at 0x20 and a
    ``prime256v1`` OID at 0xa0 are two different DER objects, and merging them attached
    a curve to a pattern that cannot establish one. Distinct offsets are distinct
    observations -- that is what an offset means.

    Findings with no offset (supplied mock evidence) fall back to the locator, which
    already distinguishes them, so entries in one mock file no longer collapse.

    Algorithm and library stay in the key so two *different* primitives matched at one
    offset remain separate findings.
    """
    offset = f.extra.get("offset_decimal")
    position: object = int(offset) if isinstance(offset, int) else f.locator
    return (
        f.file_path or "",
        position,
        (f.algorithm or "").upper(),
        (f.library or "").lower(),
    )


def _sort_key(f: RawFinding) -> tuple[object, ...]:
    offset = f.extra.get("offset_decimal")
    return (
        f.file_path or "",
        int(offset) if isinstance(offset, int) else 0,
        f.rule_id,
    )


def _exact_key(f: RawFinding) -> tuple[object, ...]:
    return (f.rule_id, f.locator)
