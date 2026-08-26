"""Firmware scanner tests.

Two properties matter more than detection breadth:

1. **Nothing is fabricated.** A binary pattern never establishes a key size, a usage
   role or a protocol, so those fields stay ``None``.
2. **Weak evidence is presented as weak.** An algorithm name found as text in a binary
   is capped at the string tier and flagged for review. Presenting it at the same
   confidence as an AES S-box would be the firmware form of the Stage 2
   ``logger.createHash`` defect.
"""

from __future__ import annotations

import json
import struct
from pathlib import Path
from uuid import uuid4

import pytest

from app.models.enums import DetectionMethod, SourceType
from app.scanner import ScanContext
from app.scanner.firmware import REVIEW_THRESHOLD, FirmwareScanner
from app.scanner.firmware.metadata import detect_format, parse_intel_hex
from app.scanner.firmware.signatures import match_signatures
from app.scanner.firmware.strings import extract_strings, extract_utf16_strings

CORPUS = Path(__file__).resolve().parents[2] / "examples" / "firmware"

# Real constant tables, from the standards. Used to build test images.
AES_SBOX = bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")
SHA256_K = bytes.fromhex("428a2f9871374491b5c0fbcfe9b5dba5")
MD5_T = bytes.fromhex("d76aa478e8c7b756242070dbc1bdceee")
OID_RSA = bytes.fromhex("2a864886f70d010101")
FILLER = bytes([0x00, 0x08, 0x10, 0x20]) * 32


@pytest.fixture
def scanner(kb) -> FirmwareScanner:
    return FirmwareScanner(kb)


def scan_image(scanner, tmp_path: Path, name: str, data: bytes):
    (tmp_path / name).write_bytes(data)
    return scanner.scan(ScanContext(scan_id=uuid4(), root_path=tmp_path))


def algos(outcome) -> set[str]:
    return {(e.algorithm or "").upper() for e in outcome.evidence if e.algorithm}


# =============================================================================
# Nothing fabricated
# =============================================================================
class TestNothingFabricated:
    def test_no_key_size_from_a_binary_pattern(self, scanner, tmp_path: Path) -> None:
        """An AES S-box says AES is present; it says nothing about key length."""
        outcome = scan_image(scanner, tmp_path, "fw.bin", FILLER + AES_SBOX + FILLER)
        assert outcome.evidence
        for e in outcome.evidence:
            assert e.key_size is None, "a binary pattern cannot establish a key size"

    def test_no_usage_role_from_a_binary_pattern(self, scanner, tmp_path: Path) -> None:
        """Presence of an implementation does not reveal what it is used for."""
        outcome = scan_image(scanner, tmp_path, "fw.bin", FILLER + OID_RSA + FILLER)
        for e in outcome.evidence:
            assert e.usage is None

    def test_no_protocol_from_a_binary_pattern(self, scanner, tmp_path: Path) -> None:
        outcome = scan_image(
            scanner, tmp_path, "fw.bin", FILLER + b"mbedTLS 3.5.2\x00" + FILLER
        )
        for e in outcome.evidence:
            assert e.protocol is None

    def test_random_bytes_produce_nothing(self, scanner, tmp_path: Path) -> None:
        """Pure noise must not match. Any finding here is a false positive."""
        import random

        rng = random.Random(4242)
        noise = bytes(rng.randrange(256) for _ in range(16384))
        outcome = scan_image(scanner, tmp_path, "noise.bin", noise)
        assert (
            outcome.evidence == []
        ), f"random bytes produced {len(outcome.evidence)} finding(s)"

    def test_empty_image_is_recorded_as_a_skip(self, scanner, tmp_path: Path) -> None:
        outcome = scan_image(scanner, tmp_path, "empty.bin", b"")
        assert outcome.evidence == []
        assert outcome.skip_reasons.get("empty_image") == 1


# =============================================================================
# False signatures: the control
# =============================================================================
class TestFalseSignatures:
    TEXT_ONLY = (
        b"\x00" * 16
        + b"Copyright (c) 2026 Example Corp.\x00"
        + b"This build does not implement RSA, AES or SHA-256.\x00"
        + b"error: unsupported algorithm ECDSA requested\x00"
        + b"config: crypto.aes.enabled=false\x00"
        + FILLER
    )

    def test_names_in_text_stay_at_the_string_tier(self, scanner, tmp_path: Path) -> None:
        """Algorithm names as text must not be presented as strong evidence."""
        outcome = scan_image(scanner, tmp_path, "text.bin", self.TEXT_ONLY)
        assert outcome.evidence, "the strings are still inventoried"
        for e in outcome.evidence:
            assert e.extra["detection_tier"] == "string"
            assert e.confidence <= REVIEW_THRESHOLD

    def test_string_tier_always_requires_review(self, scanner, tmp_path: Path) -> None:
        outcome = scan_image(scanner, tmp_path, "text.bin", self.TEXT_ONLY)
        for e in outcome.evidence:
            assert e.extra["requires_review"] is True
            assert e.extra.get("review_reason")

    def test_a_negation_is_not_distinguished_and_that_is_documented(
        self, scanner, tmp_path: Path
    ) -> None:
        """ "does not implement RSA" still matches, because the scanner reads bytes.

        The honest response is low confidence plus review, not a claim to understand
        the sentence. This test pins that behaviour so the limitation stays visible
        rather than being mistaken for correctness.
        """
        outcome = scan_image(scanner, tmp_path, "text.bin", self.TEXT_ONLY)
        assert "RSA" in algos(outcome)
        rsa = next(e for e in outcome.evidence if (e.algorithm or "").upper() == "RSA")
        assert rsa.confidence <= REVIEW_THRESHOLD
        assert rsa.extra["requires_review"] is True

    def test_constant_table_outranks_a_string(self, scanner, tmp_path: Path) -> None:
        """The tiers must actually separate strong from weak evidence."""
        image = self.TEXT_ONLY + AES_SBOX + FILLER
        outcome = scan_image(scanner, tmp_path, "mixed.bin", image)
        by_tier: dict[str, float] = {}
        for e in outcome.evidence:
            tier = str(e.extra["detection_tier"])
            by_tier[tier] = max(by_tier.get(tier, 0.0), e.confidence)
        assert by_tier["constant_table"] > by_tier["string"]


# =============================================================================
# Detection tiers
# =============================================================================
class TestDetectionTiers:
    @pytest.mark.parametrize(
        ("pattern", "algorithm", "tier"),
        [
            (AES_SBOX, "AES", "constant_table"),
            (SHA256_K, "SHA-256", "constant_table"),
            (MD5_T, "MD5", "constant_table"),
            (OID_RSA, "RSA", "oid"),
        ],
    )
    def test_pattern_detection(
        self, scanner, tmp_path: Path, pattern: bytes, algorithm: str, tier: str
    ) -> None:
        outcome = scan_image(scanner, tmp_path, "fw.bin", FILLER + pattern + FILLER)
        match = next(
            (
                e
                for e in outcome.evidence
                if (e.algorithm or "").upper() == algorithm.upper()
            ),
            None,
        )
        assert match is not None, f"{algorithm} not detected"
        assert match.extra["detection_tier"] == tier

    def test_library_banner_captures_version(self, scanner, tmp_path: Path) -> None:
        outcome = scan_image(
            scanner, tmp_path, "fw.bin", FILLER + b"mbedTLS 3.5.2\x00" + FILLER
        )
        banner = next(e for e in outcome.evidence if e.library == "mbedtls")
        assert banner.library_version == "3.5.2"
        assert banner.extra["detection_tier"] == "library_banner"
        assert banner.confidence >= 0.80

    def test_symbol_detection(self, scanner, tmp_path: Path) -> None:
        outcome = scan_image(
            scanner, tmp_path, "fw.bin", FILLER + b"mbedtls_ecdsa_sign\x00" + FILLER
        )
        assert "ECDSA" in algos(outcome)
        sym = next(e for e in outcome.evidence if (e.algorithm or "").upper() == "ECDSA")
        assert sym.extra["detection_tier"] == "symbol"

    def test_curve_from_an_oid(self, scanner, tmp_path: Path) -> None:
        oid_p256 = bytes.fromhex("2a8648ce3d030107")
        outcome = scan_image(scanner, tmp_path, "fw.bin", FILLER + oid_p256 + FILLER)
        match = next(e for e in outcome.evidence if e.curve)
        assert match.curve == "P-256"
        assert match.key_size is None, "a curve OID does not state a key length here"


# =============================================================================
# Provenance
# =============================================================================
class TestProvenance:
    def test_offset_is_recorded_in_hex_and_decimal(self, scanner, tmp_path: Path) -> None:
        image = FILLER + AES_SBOX + FILLER
        outcome = scan_image(scanner, tmp_path, "fw.bin", image)
        e = outcome.evidence[0]
        assert e.extra["offset"] == f"0x{len(FILLER):x}"
        assert e.extra["offset_decimal"] == len(FILLER)
        assert e.locator.endswith(f":0x{len(FILLER):x}")

    def test_every_finding_carries_the_phase_notice(
        self, scanner, tmp_path: Path
    ) -> None:
        """The honesty label travels with the evidence, not just the UI."""
        outcome = scan_image(scanner, tmp_path, "fw.bin", FILLER + AES_SBOX + FILLER)
        for e in outcome.evidence:
            notice = str(e.extra["notice"])
            assert "Simulated Firmware" in notice
            assert "Phase 1" in notice

    def test_signature_rationale_is_carried(self, scanner, tmp_path: Path) -> None:
        """A reviewer must be able to see why a pattern means what it does."""
        outcome = scan_image(scanner, tmp_path, "fw.bin", FILLER + AES_SBOX + FILLER)
        e = outcome.evidence[0]
        assert e.extra["signature_id"]
        assert e.extra["signature_rationale"]
        assert e.extra["knowledge_base_version"]

    def test_analysis_scope_is_stated(self, scanner, tmp_path: Path) -> None:
        outcome = scan_image(scanner, tmp_path, "fw.bin", FILLER + AES_SBOX + FILLER)
        scope = str(outcome.evidence[0].extra["analysis_scope"])
        assert "not confirmed use" in scope

    def test_evidence_shape(self, scanner, tmp_path: Path) -> None:
        outcome = scan_image(scanner, tmp_path, "fw.bin", FILLER + AES_SBOX + FILLER)
        e = outcome.evidence[0]
        assert e.source_type is SourceType.FIRMWARE
        assert e.detection_method is DetectionMethod.BINARY_STRING
        assert e.file_path == "fw.bin"
        assert e.rule_id.startswith("FW-")
        assert e.raw_evidence

    def test_image_provenance_is_attached(self, scanner, tmp_path: Path) -> None:
        """A version string names no cryptography, so it is provenance, not a finding."""
        image = b"Gateway firmware v2.4.1\x00" + FILLER + AES_SBOX + FILLER
        outcome = scan_image(scanner, tmp_path, "fw.bin", image)
        e = outcome.evidence[0]
        assert e.extra["firmware_version_string"] == "firmware v2.4.1"
        assert e.extra["image_size_bytes"] == len(image)
        assert e.extra["container_format"] == "raw"
        # And no evidence row exists purely for the version string.
        assert all(x.algorithm or x.library for x in outcome.evidence)


# =============================================================================
# Formats
# =============================================================================
class TestFormats:
    def test_elf_detection_and_architecture(self) -> None:
        # ELF64 little-endian, e_machine = 0xB7 (aarch64)
        header = b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + struct.pack("<HH", 2, 0xB7)
        fmt = detect_format(header + FILLER, ".bin")
        assert fmt.container == "elf"
        assert fmt.architecture == "aarch64"

    def test_raw_is_the_default(self) -> None:
        assert detect_format(FILLER, ".bin").container == "raw"

    def test_format_comes_from_content_not_extension(self) -> None:
        """A file named .bin is often an ELF; offsets would otherwise be misreported."""
        elf = b"\x7fELF\x02\x01\x01" + b"\x00" * 20
        assert detect_format(elf, ".bin").container == "elf"

    @pytest.mark.parametrize(
        ("magic", "container"),
        [
            (b"\x1f\x8b", "gzip"),
            (b"hsqs", "squashfs"),
            (b"UBI#", "ubi"),
            (b"\x27\x05\x19\x56", "uimage"),
        ],
    )
    def test_container_magics(self, magic: bytes, container: str) -> None:
        assert detect_format(magic + FILLER, ".bin").container == container

    def test_entropy_hint_flags_compressed_content(self) -> None:
        import random

        rng = random.Random(7)
        noise = bytes(rng.randrange(256) for _ in range(4096))
        assert detect_format(noise, ".bin").entropy_hint == "high"

    def test_entropy_hint_on_structured_content(self) -> None:
        assert detect_format(b"\x00" * 4096, ".bin").entropy_hint == "low"


class TestIntelHex:
    @staticmethod
    def build(payload: bytes, base: int = 0x08000000) -> bytes:
        lines = []
        upper = (base >> 16) & 0xFFFF
        rec = bytes([2, 0, 0, 4]) + struct.pack(">H", upper)
        lines.append(":" + (rec + bytes([(-sum(rec)) & 0xFF])).hex().upper())
        for off in range(0, len(payload), 16):
            chunk = payload[off : off + 16]
            addr = (base + off) & 0xFFFF
            rec = bytes([len(chunk), (addr >> 8) & 0xFF, addr & 0xFF, 0]) + chunk
            lines.append(":" + (rec + bytes([(-sum(rec)) & 0xFF])).hex().upper())
        lines.append(":00000001FF")
        return ("\n".join(lines) + "\n").encode()

    def test_decode_round_trip(self) -> None:
        payload = AES_SBOX + b"padding here" + SHA256_K
        decoded = parse_intel_hex(self.build(payload))
        assert decoded is not None
        data, base = decoded
        assert AES_SBOX in data
        assert base == 0x08000000

    def test_offsets_reported_in_the_device_address_space(
        self, scanner, tmp_path: Path
    ) -> None:
        """An offset into the text file would be useless to a reviewer."""
        payload = b"\x00" * 32 + AES_SBOX
        outcome = scan_image(scanner, tmp_path, "boot.hex", self.build(payload))
        assert outcome.evidence
        e = next(e for e in outcome.evidence if (e.algorithm or "").upper() == "AES")
        offset = int(str(e.extra["offset"]), 16)
        assert offset >= 0x08000000, "offset must be in the image address space"
        assert e.extra["container_format"] == "intel_hex"

    def test_bad_checksum_is_rejected(self) -> None:
        good = self.build(AES_SBOX).decode()
        lines = good.splitlines()
        # Corrupt the final checksum byte of a data record.
        lines[1] = lines[1][:-2] + "00"
        assert parse_intel_hex("\n".join(lines).encode()) is None

    def test_non_ascii_is_rejected(self) -> None:
        assert parse_intel_hex(b"\xff\xfe not hex at all") is None

    def test_no_data_records_is_rejected(self) -> None:
        assert parse_intel_hex(b":00000001FF\n") is None

    def test_malformed_hex_is_recorded_as_a_skip(self, scanner, tmp_path: Path) -> None:
        outcome = scan_image(scanner, tmp_path, "bad.hex", b":XXXX\n:0000\n")
        assert outcome.skip_reasons.get("malformed_intel_hex") == 1


# =============================================================================
# Mock evidence
# =============================================================================
class TestMockEvidence:
    PAYLOAD = {
        "device": "esp32-01",
        "evidence": [
            {"algorithm": "ECDSA", "offset": "0x1000", "confidence": 0.75},
            {"library": "mbedtls", "offset": "0x2000", "confidence": 0.70},
        ],
    }

    def test_mock_is_marked_simulated(self, scanner, tmp_path: Path) -> None:
        """Mock evidence must never be mistaken for analysis of a real image."""
        outcome = scan_image(
            scanner,
            tmp_path,
            "device.mockfw.json",
            json.dumps(self.PAYLOAD).encode(),
        )
        assert outcome.evidence
        for e in outcome.evidence:
            assert e.detection_method is DetectionMethod.SIMULATED
            assert e.is_simulated is True
            assert e.extra["requires_review"] is True

    def test_mock_records_the_device(self, scanner, tmp_path: Path) -> None:
        outcome = scan_image(
            scanner, tmp_path, "d.mockfw.json", json.dumps(self.PAYLOAD).encode()
        )
        assert outcome.evidence[0].extra["device"] == "esp32-01"

    def test_mock_never_fabricates_a_key_size(self, scanner, tmp_path: Path) -> None:
        payload = {
            "evidence": [
                {"algorithm": "AES", "offset": "0x1", "key_size": 256, "confidence": 0.9}
            ]
        }
        outcome = scan_image(
            scanner, tmp_path, "d.mockfw.json", json.dumps(payload).encode()
        )
        assert (
            outcome.evidence[0].key_size is None
        ), "even supplied mock evidence must not set a key size"

    def test_out_of_range_confidence_is_clamped_to_a_default(
        self, scanner, tmp_path: Path
    ) -> None:
        payload = {"evidence": [{"algorithm": "AES", "confidence": 5.0}]}
        outcome = scan_image(
            scanner, tmp_path, "d.mockfw.json", json.dumps(payload).encode()
        )
        assert 0.0 < outcome.evidence[0].confidence <= 1.0

    def test_malformed_mock_is_recorded_as_a_skip(self, scanner, tmp_path: Path) -> None:
        outcome = scan_image(scanner, tmp_path, "d.mockfw.json", b"{not json")
        assert outcome.skip_reasons.get("malformed_mock_evidence") == 1

    def test_mock_without_entries_is_recorded(self, scanner, tmp_path: Path) -> None:
        outcome = scan_image(
            scanner, tmp_path, "d.mockfw.json", json.dumps({"device": "x"}).encode()
        )
        assert outcome.skip_reasons.get("mock_evidence_missing_entries") == 1


# =============================================================================
# Reconciliation
# =============================================================================
class TestReconciliation:
    def test_nearby_patterns_are_reported_at_their_own_offsets(
        self, scanner, tmp_path: Path
    ) -> None:
        """A forward and an inverse S-box are two observations, at two offsets.

        This test previously asserted the two merge into one AES finding, on the reading
        that one table is one implementation. That reading belongs to the correlation
        layer, not the evidence layer: merging them made one row stand for bytes at an
        offset it did not cover, and the 0x100 bucket that enabled it also merged
        genuinely unrelated DER structures and fabricated a curve. Evidence records what
        was observed where; ``app.cbom.normalize`` is where "these are one
        implementation" is expressed.
        """
        sbox_inv = bytes.fromhex("52096ad53036a538bf40a39e81f3d7fb")
        image = FILLER + AES_SBOX + b"\x00" * 16 + sbox_inv + FILLER
        outcome = scan_image(scanner, tmp_path, "fw.bin", image)
        aes = [e for e in outcome.evidence if (e.algorithm or "").upper() == "AES"]
        assert len(aes) == 2
        assert len({e.extra["offset_decimal"] for e in aes}) == 2

    def test_two_rules_matching_the_same_offset_do_merge(self) -> None:
        """Merging is not abandoned -- it is narrowed to the same bytes."""
        from app.scanner.findings import RawFinding
        from app.scanner.firmware import _identity

        a = RawFinding(
            rule_id="R1",
            locator="f:0x10",
            file_path="f",
            algorithm="AES",
            extra={"offset_decimal": 0x10},
        )
        b = RawFinding(
            rule_id="R2",
            locator="f:0x10",
            file_path="f",
            algorithm="AES",
            extra={"offset_decimal": 0x10},
        )
        assert _identity(a) == _identity(b)

    def test_a_strong_finding_does_not_inherit_a_weak_ones_review_reason(
        self, scanner, tmp_path: Path
    ) -> None:
        """Regression: a 0.90 constant-table row carried a 0.35 string tier's reason.

        The row was self-contradictory -- tier ``constant_table`` at 0.90 with a review
        reason describing tier ``string`` at 0.35 -- and it inflated the CBOM's
        review-required count against a finding that did not need review.
        """
        image = AES_SBOX + b"\x00" * 0x30 + b" AES not supported \x00" + b"\x00" * 0x40
        outcome = scan_image(scanner, tmp_path, "mix.bin", image)
        strong = [e for e in outcome.evidence if e.confidence >= 0.85]
        assert strong, "the constant-table match should still be reported"
        for e in strong:
            reason = str(e.extra.get("review_reason") or "")
            assert "0.35" not in reason
            assert "'string'" not in reason

    def test_mock_entries_are_not_collapsed_by_algorithm(
        self, scanner, tmp_path: Path
    ) -> None:
        """Regression: three AES entries in one mock file became one, two discarded."""
        (tmp_path / "dev.mockfw.json").write_text(
            json.dumps(
                {
                    "device": "d1",
                    "evidence": [
                        {"algorithm": "AES", "offset": "0x1000", "confidence": 0.8},
                        {"algorithm": "AES", "offset": "0x9000", "confidence": 0.6},
                        {"algorithm": "AES", "offset": "0xF000", "confidence": 0.5},
                        {"algorithm": "RSA", "offset": "0x2000", "confidence": 0.7},
                    ],
                }
            ),
            encoding="utf-8",
        )
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=tmp_path))
        assert len(outcome.evidence) == 4

    def test_different_algorithms_nearby_stay_separate(
        self, scanner, tmp_path: Path
    ) -> None:
        """An AES table beside a SHA-256 table is two findings, not one."""
        image = FILLER + AES_SBOX + SHA256_K + FILLER
        outcome = scan_image(scanner, tmp_path, "fw.bin", image)
        assert {"AES", "SHA-256"} <= algos(outcome)

    def test_distant_occurrences_stay_separate(self, scanner, tmp_path: Path) -> None:
        """The same algorithm far apart is two locations worth reporting."""
        image = AES_SBOX + b"\x00" * 4096 + AES_SBOX
        outcome = scan_image(scanner, tmp_path, "fw.bin", image)
        aes = [e for e in outcome.evidence if (e.algorithm or "").upper() == "AES"]
        assert len(aes) == 2


# =============================================================================
# Signature matching mechanics
# =============================================================================
class TestSignatureMatching:
    def test_match_cap_is_enforced(self, kb) -> None:
        """A pattern repeated thousands of times must not flood the findings."""
        from app.scanner.firmware.signatures import MAX_MATCHES_PER_SIGNATURE

        image = AES_SBOX * 200
        matches = [
            m
            for m in match_signatures(image, kb.firmware_signatures)
            if m.signature.id == "fw-aes-sbox-forward"
        ]
        assert len(matches) <= MAX_MATCHES_PER_SIGNATURE

    def test_offsets_are_accurate(self, kb) -> None:
        """A wrong offset makes a finding unverifiable."""
        prefix = b"\xaa" * 137
        image = prefix + AES_SBOX
        matches = [
            m
            for m in match_signatures(image, kb.firmware_signatures)
            if m.signature.id == "fw-aes-sbox-forward"
        ]
        assert matches
        assert matches[0].offset == len(prefix)

    def test_excerpt_is_sanitised(self, kb) -> None:
        """Control bytes must not survive into stored evidence."""
        image = b"\x00\x01\x02" + AES_SBOX + b"\x1b[31m"
        matches = match_signatures(image, kb.firmware_signatures)
        for m in matches:
            assert "\x00" not in m.excerpt
            assert "\x1b" not in m.excerpt

    def test_no_signature_matches_empty_input(self, kb) -> None:
        assert match_signatures(b"", kb.firmware_signatures) == []

    def test_scanner_without_signatures_produces_nothing(
        self, kb, tmp_path: Path
    ) -> None:
        """A knowledge base with no signature dataset yields no findings, not a crash."""
        import dataclasses

        stripped = dataclasses.replace(kb, firmware_signatures=())
        scanner = FirmwareScanner(stripped)
        (tmp_path / "fw.bin").write_bytes(FILLER + AES_SBOX + FILLER)
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=tmp_path))
        assert outcome.evidence == []


class TestStringExtraction:
    def test_finds_printable_runs_with_offsets(self) -> None:
        data = b"\x00\x00hello world\x00\x00bye"
        found = {s.text: s.offset for s in extract_strings(data, min_length=3)}
        assert found["hello world"] == 2
        assert found["bye"] == 15

    def test_short_runs_are_ignored(self) -> None:
        assert extract_strings(b"\x00ab\x00cd\x00", min_length=4) == []

    def test_cap_is_enforced(self) -> None:
        data = b"abcd\x00" * 5000
        assert len(extract_strings(data, max_strings=10)) == 10

    def test_long_run_is_split_not_dropped(self) -> None:
        data = b"x" * 1000
        found = extract_strings(data)
        assert found
        assert all(len(s.text) <= 256 for s in found)

    def test_utf16_extraction(self) -> None:
        data = b"\x00" + "hello".encode("utf-16-le") + b"\xff"
        found = [s.text for s in extract_utf16_strings(data, min_length=4)]
        assert "hello" in found


# =============================================================================
# Corpus
# =============================================================================
@pytest.mark.skipif(not CORPUS.is_dir(), reason="firmware corpus not present")
class TestCorpus:
    def test_random_noise_image_yields_nothing(self, scanner) -> None:
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=CORPUS))
        noise = [e for e in outcome.evidence if "random_noise" in (e.file_path or "")]
        assert noise == []

    def test_false_signature_image_is_string_tier_only(self, scanner) -> None:
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=CORPUS))
        fp = [e for e in outcome.evidence if "false_signatures" in (e.file_path or "")]
        assert fp, "the control file should still be inventoried"
        assert {str(e.extra["detection_tier"]) for e in fp} == {"string"}
        assert max(e.confidence for e in fp) <= REVIEW_THRESHOLD
        assert all(e.extra["requires_review"] for e in fp)

    def test_genuine_image_finds_constant_tables(self, scanner) -> None:
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=CORPUS))
        gateway = [e for e in outcome.evidence if "gateway" in (e.file_path or "")]
        tiers = {str(e.extra["detection_tier"]) for e in gateway}
        assert "constant_table" in tiers
        assert "library_banner" in tiers

    def test_legacy_image_finds_deprecated_primitives(self, scanner) -> None:
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=CORPUS))
        legacy = {
            (e.algorithm or "").upper()
            for e in outcome.evidence
            if "legacy" in (e.file_path or "")
        }
        assert {"MD5", "SHA-1", "DES"} <= legacy

    def test_no_corpus_finding_fabricates_a_field(self, scanner) -> None:
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=CORPUS))
        for e in outcome.evidence:
            assert e.key_size is None
            assert e.usage is None
            assert e.protocol is None

    def test_every_binary_finding_has_an_offset(self, scanner) -> None:
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=CORPUS))
        for e in outcome.evidence:
            assert e.extra.get("offset"), e.locator


class TestHostileImageDoesNotAbortTheScan:
    """Regression: Stage 3 defect 10, firmware half.

    The firmware scanner shared the dependency scanner's fault: evidence construction ran
    inside a generator, so one finding the model rejected discarded the entire scan. Both
    now convert per finding and record the failure.
    """

    def test_overlong_extracted_string_is_bounded(self, scanner, tmp_path: Path) -> None:
        # A single enormous run of printable text carrying an algorithm name.
        blob = b"AES-256-CBC" + b"X" * 5_000
        (tmp_path / "hostile.bin").write_bytes(blob)
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=tmp_path))
        for e in outcome.evidence:
            assert len(e.locator) <= 256
            assert len(e.algorithm or "") <= 256

    def test_one_hostile_image_does_not_suppress_another(
        self, scanner, tmp_path: Path
    ) -> None:
        (tmp_path / "hostile.bin").write_bytes(b"AES-256-CBC" + b"X" * 5_000)
        (tmp_path / "clean.bin").write_bytes(
            b"\x00" * 32
            + bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")
            + b"\x00" * 32
        )
        outcome = scanner.scan(ScanContext(scan_id=uuid4(), root_path=tmp_path))
        assert "clean.bin" in {e.file_path for e in outcome.evidence}
