"""Knowledge base loading, validation and resolution tests.

These tests assert against the **shipped** datasets, not fixtures. The knowledge
base is product content: an unsourced classification or a broken cross-reference in
`knowledge/` is a defect regardless of whether the loader code is correct.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.knowledge import (
    DatasetNotFoundError,
    KnowledgeBase,
    KnowledgeBaseLoader,
    MalformedDatasetError,
    ManifestNotFoundError,
    load_knowledge_base,
)
from app.models.enums import CryptoUsage, QuantumClassification


class TestLoading:
    def test_loads_shipped_knowledge_base(self, kb: KnowledgeBase) -> None:
        assert kb.version == "1.0.0"
        assert kb.schema_version == "1.0"
        assert kb.risk_rules is not None

    def test_all_dataset_families_present(self, kb: KnowledgeBase) -> None:
        stats = kb.stats()
        assert stats["algorithms"] > 0
        assert stats["protocols"] > 0
        assert stats["libraries"] > 0
        assert stats["hardware"] > 0
        assert stats["migrations"] > 0
        assert stats["risk_factors"] > 0

    def test_missing_manifest_raises(self, tmp_path: Path) -> None:
        with pytest.raises(ManifestNotFoundError):
            load_knowledge_base(tmp_path)

    def test_malformed_json_raises_with_path(self, kb_copy: Path) -> None:
        (kb_copy / "algorithms" / "classical.json").write_text(
            "{not valid json", encoding="utf-8"
        )
        with pytest.raises(MalformedDatasetError) as exc:
            load_knowledge_base(kb_copy)
        assert "classical.json" in str(exc.value)

    def test_schema_violation_raises(self, kb_copy: Path) -> None:
        """An unrecognised key must fail, not be silently dropped.

        A typo like ``quantum_classifcation`` would otherwise leave an entry
        unclassified while appearing to load successfully.
        """
        path = kb_copy / "algorithms" / "classical.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        data["algorithms"][0]["quantum_classifcation"] = "QUANTUM_VULNERABLE"
        path.write_text(json.dumps(data), encoding="utf-8")
        with pytest.raises(MalformedDatasetError):
            load_knowledge_base(kb_copy)

    def test_declared_but_missing_dataset_raises(self, kb_copy: Path) -> None:
        (kb_copy / "algorithms" / "pqc.json").unlink()
        with pytest.raises(DatasetNotFoundError):
            load_knowledge_base(kb_copy)

    def test_path_traversal_in_manifest_rejected(self, kb_copy: Path) -> None:
        """A manifest must not be able to read files outside the KB root."""
        manifest_path = kb_copy / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["datasets"]["algorithms"] = ["../../../etc/passwd"]
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        with pytest.raises(MalformedDatasetError) as exc:
            load_knowledge_base(kb_copy)
        assert "escapes" in str(exc.value)


class TestInvariant9NoUnsourcedClaims:
    """Every positive quantum claim in the shipped data must cite its basis."""

    def test_every_classified_algorithm_has_rationale_and_references(
        self, kb: KnowledgeBase
    ) -> None:
        for entry in kb.algorithms:
            if entry.quantum_classification is QuantumClassification.UNKNOWN:
                continue
            assert entry.quantum_rationale, (
                f"{entry.id} asserts {entry.quantum_classification.value} without a "
                f"rationale"
            )
            assert entry.references, (
                f"{entry.id} asserts {entry.quantum_classification.value} without a "
                f"reference"
            )

    def test_schema_rejects_claim_without_rationale(self, kb_copy: Path) -> None:
        path = kb_copy / "algorithms" / "classical.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        del data["algorithms"][0]["quantum_rationale"]
        path.write_text(json.dumps(data), encoding="utf-8")
        with pytest.raises(MalformedDatasetError) as exc:
            load_knowledge_base(kb_copy)
        assert "quantum_rationale" in str(exc.value)

    def test_schema_rejects_claim_without_references(self, kb_copy: Path) -> None:
        path = kb_copy / "algorithms" / "classical.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        data["algorithms"][0]["references"] = []
        path.write_text(json.dumps(data), encoding="utf-8")
        with pytest.raises(MalformedDatasetError) as exc:
            load_knowledge_base(kb_copy)
        assert "reference" in str(exc.value)

    def test_no_quantum_timeline_predictions_in_datasets(
        self, knowledge_root: Path
    ) -> None:
        """The knowledge base must not predict when quantum computers will arrive.

        Such timelines are not established fact. Rationales state attack
        *mechanisms* (Shor, Grover) and cite standards instead.
        """
        forbidden = ("by 2030 quantum", "will be broken by 20", "expected by 20")
        for path in knowledge_root.rglob("*.json"):
            text = path.read_text(encoding="utf-8").lower()
            for phrase in forbidden:
                assert phrase not in text, f"{path.name} contains a timeline claim"


class TestResolution:
    """Invariant 4: normalization happens here, from raw observed tokens."""

    @pytest.mark.parametrize(
        ("token", "expected_id"),
        [
            ("RSA", "rsa"),
            ("rsa", "rsa"),
            ("RSA-PSS", "rsa"),
            ("ECDSA", "ecdsa"),
            ("ECDH", "ecdh"),
            ("Ed25519", "ed25519"),
            ("X25519", "x25519"),
            ("AES", "aes"),
            ("AES-256", "aes"),
            ("aes-256-gcm", "aes"),
            ("3DES", "3des"),
            ("DESede", "3des"),
            ("DES", "des"),
            ("ChaCha20", "chacha20"),
            ("MD5", "md5"),
            ("SHA-1", "sha1"),
            ("SHA1", "sha1"),
            ("SHA-256", "sha256"),
            ("SHA-512", "sha512"),
            ("SHA-3", "sha3"),
            ("ML-KEM", "ml-kem"),
            ("MLKEM", "ml-kem"),
            ("Kyber", "ml-kem"),
            ("ML-DSA", "ml-dsa"),
            ("Dilithium", "ml-dsa"),
            ("SLH-DSA", "slh-dsa"),
            ("SPHINCS+", "slh-dsa"),
            ("RS256", "rsa"),
            ("ES256", "ecdsa"),
        ],
    )
    def test_resolves_known_tokens(
        self, kb: KnowledgeBase, token: str, expected_id: str
    ) -> None:
        fact = kb.resolve_algorithm(token)
        assert fact is not None, f"{token} should resolve"
        assert fact.entry.id == expected_id

    @pytest.mark.parametrize(
        ("token", "expected_id"),
        [
            # JCA composite signature strings: the SIGNING algorithm determines
            # quantum exposure, not the hash. Resolving SHA256withRSA to sha256
            # would classify an RSA signature as QUANTUM_IMPACT instead of
            # QUANTUM_VULNERABLE -- a silent under-report. Regression guard for a
            # real defect found in Stage 1 (see docs/PROCESS_LOG.md).
            ("SHA256withRSA", "rsa"),
            ("SHA1withRSA", "rsa"),
            ("SHA384withRSA", "rsa"),
            ("SHA512withRSA", "rsa"),
            ("SHA256withECDSA", "ecdsa"),
            ("SHA384withECDSA", "ecdsa"),
            ("SHA1withDSA", "dsa"),
            # Cipher transformation strings resolve to the cipher.
            ("AES/GCM/NoPadding", "aes"),
            ("AES/CBC/PKCS5Padding", "aes"),
            ("DESede/CBC/PKCS5Padding", "3des"),
            ("DES/CBC/PKCS5Padding", "des"),
            # Keyed constructions resolve to the construction, not the inner hash:
            # HMAC-SHA1 is not broken by the SHA-1 collision attacks, because HMAC
            # does not rely on collision resistance alone.
            ("HmacSHA256", "hmac"),
            ("HmacSHA1", "hmac"),
            ("HmacSHA512", "hmac"),
            # Nested constructions resolve to the OUTER one: for a KDF finding,
            # "this is PBKDF2" is more informative than "this uses HMAC".
            ("PBKDF2WithHmacSHA256", "pbkdf2"),
        ],
    )
    def test_resolves_composite_tokens_to_signing_algorithm(
        self, kb: KnowledgeBase, token: str, expected_id: str
    ) -> None:
        fact = kb.resolve_algorithm(token)
        assert fact is not None, f"{token} should resolve"
        assert fact.entry.id == expected_id, (
            f"{token} resolved to {fact.entry.id}, expected {expected_id}"
        )

    @pytest.mark.parametrize(
        "token", ["Wobblecrypt", "NotACipher", "MyCustomCrypto", "FooBar99", ""]
    )
    def test_unknown_tokens_return_none(self, kb: KnowledgeBase, token: str) -> None:
        """Invariant 9: unresolvable means None, never a guess."""
        assert kb.resolve_algorithm(token) is None

    def test_none_token_returns_none(self, kb: KnowledgeBase) -> None:
        assert kb.resolve_algorithm(None) is None

    def test_key_size_band_resolution(self, kb: KnowledgeBase) -> None:
        weak = kb.resolve_algorithm("RSA", key_size=1024)
        strong = kb.resolve_algorithm("RSA", key_size=4096)
        assert weak is not None and strong is not None
        assert weak.key_size_band != strong.key_size_band

    def test_no_key_size_yields_no_band(self, kb: KnowledgeBase) -> None:
        """Invariant 9: an absent key size must not be filled in."""
        fact = kb.resolve_algorithm("RSA", key_size=None)
        assert fact is not None
        assert fact.key_size_band is None

    def test_aes_128_and_256_have_different_bands(self, kb: KnowledgeBase) -> None:
        """Regression guard: these once shared a band, so key strength could not
        distinguish them despite differing effective quantum security."""
        aes128 = kb.resolve_algorithm("AES", key_size=128)
        aes256 = kb.resolve_algorithm("AES", key_size=256)
        assert aes128 is not None and aes256 is not None
        assert aes128.key_size_band != aes256.key_size_band


class TestClassifications:
    """Spot-check the classifications the brief names explicitly (section 10)."""

    @pytest.mark.parametrize(
        ("token", "expected"),
        [
            ("RSA", QuantumClassification.QUANTUM_VULNERABLE),
            ("ECDSA", QuantumClassification.QUANTUM_VULNERABLE),
            ("ECDH", QuantumClassification.QUANTUM_VULNERABLE),
            ("DH", QuantumClassification.QUANTUM_VULNERABLE),
            ("Ed25519", QuantumClassification.QUANTUM_VULNERABLE),
            ("X25519", QuantumClassification.QUANTUM_VULNERABLE),
            ("AES", QuantumClassification.QUANTUM_IMPACT),
            ("SHA-256", QuantumClassification.QUANTUM_IMPACT),
            ("SHA-512", QuantumClassification.QUANTUM_RESILIENT),
            ("SHA-3", QuantumClassification.QUANTUM_RESILIENT),
            ("ML-KEM", QuantumClassification.PQC_NATIVE),
            ("ML-DSA", QuantumClassification.PQC_NATIVE),
            ("SLH-DSA", QuantumClassification.PQC_NATIVE),
        ],
    )
    def test_expected_classifications(
        self, kb: KnowledgeBase, token: str, expected: QuantumClassification
    ) -> None:
        fact = kb.resolve_algorithm(token)
        assert fact is not None
        assert fact.quantum_classification is expected


class TestMigrationMappings:
    """Invariant: recommendations must be role-aware."""

    def test_rsa_signature_targets_signature_schemes(self, kb: KnowledgeBase) -> None:
        mappings = kb.migrations_for("rsa", CryptoUsage.SIGNATURE)
        assert mappings
        targets = {t for m in mappings for t in m.target_algorithms}
        assert targets <= {"ml-dsa", "slh-dsa"}, (
            "an RSA signature must not be told to adopt a KEM"
        )

    def test_rsa_key_establishment_targets_kem(self, kb: KnowledgeBase) -> None:
        mappings = kb.migrations_for("rsa", CryptoUsage.KEY_ESTABLISHMENT)
        assert mappings
        targets = {t for m in mappings for t in m.target_algorithms}
        assert "ml-kem" in targets

    def test_ecdh_maps_to_kem_not_signature(self, kb: KnowledgeBase) -> None:
        mappings = kb.migrations_for("ecdh", CryptoUsage.KEY_ESTABLISHMENT)
        assert mappings
        targets = {t for m in mappings for t in m.target_algorithms}
        assert targets == {"ml-kem"}

    def test_aes_is_parameter_upgrade_not_pqc_replacement(
        self, kb: KnowledgeBase
    ) -> None:
        """No NIST PQC standard replaces a symmetric cipher; recommending one
        would be a category error."""
        mappings = kb.migrations_for("aes", CryptoUsage.ENCRYPTION)
        assert mappings
        for m in mappings:
            assert m.strategy.value == "parameter_upgrade"
            assert set(m.target_algorithms) == {"aes"}

    def test_pqc_native_algorithms_need_no_action(self, kb: KnowledgeBase) -> None:
        for algo, role in [
            ("ml-kem", CryptoUsage.KEY_ESTABLISHMENT),
            ("ml-dsa", CryptoUsage.SIGNATURE),
            ("slh-dsa", CryptoUsage.SIGNATURE),
        ]:
            mappings = kb.migrations_for(algo, role)
            assert mappings, f"{algo} should have a mapping"
            assert all(m.strategy.value == "no_action" for m in mappings)

    def test_every_mapping_has_rationale_and_references(
        self, kb: KnowledgeBase
    ) -> None:
        for m in kb.migrations:
            assert m.rationale
            assert m.references, f"mapping {m.mapping_id} lacks references"

    def test_all_mapping_targets_resolve(self, kb: KnowledgeBase) -> None:
        """A recommendation must never name an algorithm ECDAT knows nothing about."""
        for m in kb.migrations:
            assert kb.algorithm_by_id(m.from_algorithm) is not None
            for target in m.target_algorithms:
                assert kb.algorithm_by_id(target) is not None


class TestReferentialIntegrity:
    def test_library_provided_algorithms_resolve(self, kb: KnowledgeBase) -> None:
        for lib in kb.libraries:
            for algo in lib.provides_algorithms:
                assert kb.algorithm_by_id(algo) is not None, (
                    f"library {lib.id} references unknown algorithm {algo}"
                )

    def test_hardware_supported_algorithms_resolve(self, kb: KnowledgeBase) -> None:
        for hw in kb.hardware:
            for algo in hw.supported_algorithms:
                assert kb.algorithm_by_id(algo) is not None

    def test_duplicate_alias_is_rejected(self, kb_copy: Path) -> None:
        """Ambiguous aliases would make resolution order-dependent.

        Guard against reintroducing the Stage 1 defect where a composite token was
        declared as an alias of two different algorithms.
        """
        path = kb_copy / "algorithms" / "classical.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        data["algorithms"][0]["names"].append("AES")  # already owned by aes
        path.write_text(json.dumps(data), encoding="utf-8")
        with pytest.raises(Exception) as exc:
            KnowledgeBaseLoader(kb_copy).load()
        assert "ambiguous" in str(exc.value).lower() or "both" in str(exc.value).lower()


class TestVersioning:
    def test_version_is_reported(self, kb: KnowledgeBase) -> None:
        assert kb.version
        assert kb.risk_model_version

    def test_two_versions_can_coexist(self, kb: KnowledgeBase, kb_copy: Path) -> None:
        """Invariant 6 prerequisite: re-evaluation needs both versions in memory."""
        manifest_path = kb_copy / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["version"] = "1.1.0"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

        kb_new = load_knowledge_base(kb_copy)
        assert kb.version == "1.0.0"
        assert kb_new.version == "1.1.0"
        assert kb.resolve_algorithm("RSA") is not None
        assert kb_new.resolve_algorithm("RSA") is not None
