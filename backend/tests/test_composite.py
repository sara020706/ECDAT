"""Composite algorithm token parser tests.

The first class in this file is the regression guard for the Stage 1 defect. It is the
most important test in Stage 2: a naive longest-substring matcher resolves
``SHA256withRSA`` to SHA-256 rather than RSA, which classifies every RSA signature in a
Java codebase as QUANTUM_IMPACT instead of QUANTUM_VULNERABLE. That is a silent
under-report of exactly the finding ECDAT exists to surface, so it is tested from
several angles rather than once.
"""

from __future__ import annotations

import pytest

from app.models.enums import CryptoUsage
from app.scanner.composite import parse_composite


class TestStage1CompositeRegression:
    """Guards the Stage 1 SHA256withRSA defect. See docs/PROCESS_LOG.md."""

    @pytest.mark.parametrize(
        ("token", "algorithm", "hash_algorithm"),
        [
            ("SHA256withRSA", "RSA", "SHA-256"),
            ("SHA1withRSA", "RSA", "SHA-1"),
            ("SHA384withRSA", "RSA", "SHA-384"),
            ("SHA512withRSA", "RSA", "SHA-512"),
            ("MD5withRSA", "RSA", "MD5"),
            ("SHA256withECDSA", "ECDSA", "SHA-256"),
            ("SHA384withECDSA", "ECDSA", "SHA-384"),
            ("SHA512withECDSA", "ECDSA", "SHA-512"),
            ("SHA1withDSA", "DSA", "SHA-1"),
            ("SHA256withDSA", "DSA", "SHA-256"),
        ],
    )
    def test_signing_algorithm_wins_over_digest(
        self, token: str, algorithm: str, hash_algorithm: str
    ) -> None:
        """The *signing* algorithm is the primary algorithm, never the digest.

        This is the whole defect: length is not a proxy for cryptographic
        significance, and 'sha256' is longer than 'rsa'.
        """
        parts = parse_composite(token)
        assert parts.algorithm == algorithm, (
            f"{token} must report {algorithm} as the primary algorithm, not "
            f"{parts.algorithm} -- reporting the digest under-classifies the finding"
        )
        assert parts.hash_algorithm == hash_algorithm

    def test_digest_is_never_the_primary_algorithm(self) -> None:
        """Explicit statement of the invariant, independent of the table above."""
        for digest in ("SHA256", "SHA1", "SHA512", "MD5"):
            for signer in ("RSA", "DSA", "ECDSA"):
                parts = parse_composite(f"{digest}with{signer}")
                assert parts.algorithm == signer
                assert parts.algorithm not in (
                    "SHA-256", "SHA-1", "SHA-512", "MD5", "sha256",
                )

    def test_usage_is_signature(self) -> None:
        assert parse_composite("SHA256withRSA").usage_hint is CryptoUsage.SIGNATURE

    def test_raw_token_is_always_preserved(self) -> None:
        """Instruction 2: the composite must remain available verbatim."""
        for token in ("SHA256withRSA", "AES/GCM/NoPadding", "RS256", "aes-256-gcm"):
            assert parse_composite(token).raw_token == token

    def test_pss_variant_recorded(self) -> None:
        parts = parse_composite("SHA256withRSAandMGF1")
        assert parts.algorithm == "RSA"
        assert parts.hash_algorithm == "SHA-256"
        assert parts.mgf == "MGF1"
        assert parts.padding == "PSS"

    def test_none_digest_yields_no_hash(self) -> None:
        """NONEwithRSA signs a pre-computed digest; there is no hash to report."""
        parts = parse_composite("NONEwithRSA")
        assert parts.algorithm == "RSA"
        assert parts.hash_algorithm is None


class TestNotNaiveSubstringMatching:
    """Instruction 3: no naive longest-substring matching.

    These cases all *contain* a known algorithm alias as a substring but must not be
    read as that algorithm.
    """

    @pytest.mark.parametrize(
        "token",
        [
            "connectWithRetry",
            "dealWithIt",
            "runWithTimeout",
            "startWithDelay",
            "MyCustomThing",
            "processWithCallback",
        ],
    )
    def test_english_identifiers_are_not_composites(self, token: str) -> None:
        parts = parse_composite(token)
        assert not parts.parsed, f"{token} must not parse as a composite token"
        assert parts.algorithm is None

    def test_kdf_outranks_the_with_split(self) -> None:
        """PBKDF2WithHmacSHA256 contains 'With'.

        The outer KDF is the informative answer, not the inner PRF -- 'this is
        PBKDF2' tells a reviewer more than 'this uses HMAC'.
        """
        parts = parse_composite("PBKDF2WithHmacSHA256")
        assert parts.algorithm == "PBKDF2"
        assert parts.hash_algorithm == "SHA-256"
        assert parts.usage_hint is CryptoUsage.KDF


class TestCipherTransformations:
    @pytest.mark.parametrize(
        ("token", "algorithm", "mode", "padding"),
        [
            ("AES/GCM/NoPadding", "AES", "GCM", "NoPadding"),
            ("AES/CBC/PKCS5Padding", "AES", "CBC", "PKCS5Padding"),
            ("AES/ECB/PKCS5Padding", "AES", "ECB", "PKCS5Padding"),
            ("DESede/CBC/PKCS5Padding", "DESede", "CBC", "PKCS5Padding"),
            ("DES/CBC/PKCS5Padding", "DES", "CBC", "PKCS5Padding"),
        ],
    )
    def test_slots_are_positional(
        self, token: str, algorithm: str, mode: str, padding: str
    ) -> None:
        parts = parse_composite(token)
        assert parts.algorithm == algorithm
        assert parts.mode == mode
        assert parts.padding == padding
        assert parts.usage_hint is CryptoUsage.ENCRYPTION

    def test_unknown_second_segment_is_not_asserted_as_a_mode(self) -> None:
        parts = parse_composite("AES/NotAMode/NoPadding")
        assert parts.algorithm == "AES"
        assert parts.notes, "an unrecognised segment must be noted, not silently kept"


class TestKeyedConstructions:
    @pytest.mark.parametrize(
        ("token", "hash_algorithm"),
        [
            ("HmacSHA256", "SHA-256"),
            ("HmacSHA1", "SHA-1"),
            ("HmacSHA384", "SHA-384"),
            ("HmacSHA512", "SHA-512"),
        ],
    )
    def test_construction_is_the_algorithm(
        self, token: str, hash_algorithm: str
    ) -> None:
        """HMAC-SHA1 is not broken by the SHA-1 collision attacks.

        HMAC does not rely on collision resistance alone, so reporting the inner
        digest as the algorithm would misstate the security properties.
        """
        parts = parse_composite(token)
        assert parts.algorithm == "HMAC"
        assert parts.hash_algorithm == hash_algorithm
        assert parts.usage_hint is CryptoUsage.MAC

    def test_hmac_sha1_resolves_despite_equal_alias_length(self) -> None:
        """Regression: 'hmac' and 'sha1' are both four characters.

        A longest-alias matcher hit a tie here and returned nothing at all, so
        HmacSHA1 silently produced no algorithm.
        """
        parts = parse_composite("HmacSHA1")
        assert parts.algorithm == "HMAC"


class TestJoseIdentifiers:
    @pytest.mark.parametrize(
        ("alg", "algorithm", "hash_algorithm", "usage"),
        [
            ("RS256", "RSA", "SHA-256", CryptoUsage.SIGNATURE),
            ("RS512", "RSA", "SHA-512", CryptoUsage.SIGNATURE),
            ("PS256", "RSA", "SHA-256", CryptoUsage.SIGNATURE),
            ("ES256", "ECDSA", "SHA-256", CryptoUsage.SIGNATURE),
            ("ES384", "ECDSA", "SHA-384", CryptoUsage.SIGNATURE),
            ("EdDSA", "Ed25519", None, CryptoUsage.SIGNATURE),
        ],
    )
    def test_signature_algs(
        self, alg: str, algorithm: str, hash_algorithm: str | None, usage: CryptoUsage
    ) -> None:
        parts = parse_composite(alg)
        assert parts.algorithm == algorithm
        assert parts.hash_algorithm == hash_algorithm
        assert parts.usage_hint is usage

    @pytest.mark.parametrize("alg", ["HS256", "HS384", "HS512"])
    def test_hmac_algs_are_macs_not_signatures(self, alg: str) -> None:
        """JWS calls the field 'signature', but HS* is a symmetric MAC.

        It authenticates with a shared key and provides no non-repudiation, so
        reporting it as a digital signature would overstate what it offers -- and the
        role feeds the risk model's crypto_role factor.
        """
        parts = parse_composite(alg)
        assert parts.algorithm == "HMAC"
        assert parts.usage_hint is CryptoUsage.MAC

    def test_es256_records_its_curve(self) -> None:
        assert parse_composite("ES256").curve == "P-256"

    @pytest.mark.parametrize(
        ("alg", "algorithm", "key_size"),
        [
            ("A128GCM", "AES", 128),
            ("A256GCM", "AES", 256),
            ("A192KW", "AES", 192),
        ],
    )
    def test_jwe_encryption_algs(
        self, alg: str, algorithm: str, key_size: int
    ) -> None:
        parts = parse_composite(alg)
        assert parts.algorithm == algorithm
        assert parts.key_size == key_size

    def test_jwe_composite_key_agreement(self) -> None:
        parts = parse_composite("ECDH-ES+A128KW")
        assert parts.algorithm == "ECDH"
        assert parts.usage_hint is CryptoUsage.KEY_ESTABLISHMENT


class TestOpenSslForms:
    @pytest.mark.parametrize(
        ("token", "algorithm", "key_size", "mode"),
        [
            ("aes-256-gcm", "AES", 256, "GCM"),
            ("aes-128-cbc", "AES", 128, "CBC"),
            ("aes-192-ctr", "AES", 192, "CTR"),
        ],
    )
    def test_cipher_strings(
        self, token: str, algorithm: str, key_size: int, mode: str
    ) -> None:
        parts = parse_composite(token)
        assert parts.algorithm == algorithm
        assert parts.key_size == key_size
        assert parts.mode == mode

    @pytest.mark.parametrize("token", ["des-ede3-cbc", "des-ede-cbc"])
    def test_triple_des_is_not_reported_as_des(self, token: str) -> None:
        """Regression: ordered regex alternation matched 'des' before 'des-ede3'.

        DES and Triple DES are different algorithms with different classifications,
        so flattening one into the other is a misidentification, not a cosmetic slip.
        """
        parts = parse_composite(token)
        assert parts.algorithm == "DESede"
        assert parts.algorithm != "DES"

    def test_single_des_still_reports_des(self) -> None:
        assert parse_composite("des-cbc").algorithm == "DES"

    def test_chacha20_poly1305_is_an_aead(self) -> None:
        parts = parse_composite("chacha20-poly1305")
        assert parts.algorithm == "ChaCha20"
        assert parts.mode == "Poly1305"

    @pytest.mark.parametrize(
        ("token", "algorithm", "hash_algorithm"),
        [
            ("RSA-SHA256", "RSA", "SHA-256"),
            ("RSA-SHA512", "RSA", "SHA-512"),
            ("sha256WithRSAEncryption", "RSA", "SHA-256"),
            ("ecdsa-with-SHA256", "ECDSA", "SHA-256"),
        ],
    )
    def test_signature_forms(
        self, token: str, algorithm: str, hash_algorithm: str
    ) -> None:
        parts = parse_composite(token)
        assert parts.algorithm == algorithm
        assert parts.hash_algorithm == hash_algorithm


class TestDigestSpelling:
    @pytest.mark.parametrize(
        ("token", "expected"),
        [
            ("sha256", "SHA-256"),
            ("SHA256", "SHA-256"),
            ("sha-256", "SHA-256"),
            ("sha1", "SHA-1"),
            ("sha3_256", "SHA3-256"),
            ("sha3-512", "SHA3-512"),
            ("md5", "MD5"),
        ],
    )
    def test_consistent_spelling(self, token: str, expected: str) -> None:
        """Spelling is normalised for readability and grouping.

        This is presentation, not classification -- the knowledge base resolves
        either spelling, and the raw token is preserved regardless.
        """
        assert parse_composite(token).algorithm == expected


class TestUnparsedIsHonest:
    @pytest.mark.parametrize(
        "token", ["Wobblecrypt", "MyCipher9000", "totally-made-up", ""]
    )
    def test_unknown_tokens_are_marked_unparsed(self, token: str) -> None:
        """An unparsed token is a legitimate outcome, not an error.

        The raw token still becomes evidence and the knowledge base gets its chance
        to resolve it. Guessing would be worse than declining.
        """
        parts = parse_composite(token)
        assert not parts.parsed
        assert parts.raw_token == token.strip()

    def test_no_key_size_is_invented(self) -> None:
        """Only a token that *states* a key size reports one."""
        assert parse_composite("AES").key_size is None
        assert parse_composite("SHA256withRSA").key_size is None
        assert parse_composite("aes-256-gcm").key_size == 256

    def test_quotes_are_stripped(self) -> None:
        assert parse_composite('"SHA256withRSA"').algorithm == "RSA"


class TestReversedAndEncodedSignatureForms:
    """Regressions from the Stage 2 adversarial review.

    Every one of these was the *same class* as the original Stage 1 defect: the
    parser picked the wrong half of a composite, or invented a field. That the class
    recurred four more times after being "fixed" is the argument for testing token
    grammars exhaustively rather than by example.
    """

    @pytest.mark.parametrize(
        ("token", "algorithm", "hash_algorithm"),
        [
            # BouncyCastle registers the reversed spelling for several signatures.
            ("ECDSAWITHSHA1", "ECDSA", "SHA-1"),
            ("DSAWITHSHA1", "DSA", "SHA-1"),
            ("RSAWITHSHA256", "RSA", "SHA-256"),
            ("ECDSAwithSHA256", "ECDSA", "SHA-256"),
            ("ECDSAWITHSHA512", "ECDSA", "SHA-512"),
        ],
    )
    def test_reversed_spelling_still_yields_the_signing_algorithm(
        self, token: str, algorithm: str, hash_algorithm: str
    ) -> None:
        """`<signer>with<digest>` must not report the digest as the algorithm.

        The regex is order-blind, so the original guard -- which checked only the
        right-hand half -- accepted `SHA1` as a signing algorithm and emitted
        `algorithm=SHA1, hash=ECDSA`. That asserts ECDSA is a hash function, and
        classifies an ECDSA signature as QUANTUM_IMPACT rather than
        QUANTUM_VULNERABLE.
        """
        parts = parse_composite(token)
        assert parts.algorithm == algorithm, (
            f"{token} must report the signing algorithm {algorithm}, not "
            f"{parts.algorithm}"
        )
        assert parts.hash_algorithm == hash_algorithm

    def test_both_halves_digests_declines_rather_than_guessing(self) -> None:
        """If neither half can be identified as the signer, guessing is wrong."""
        parts = parse_composite("SHA256withSHA512")
        assert not parts.parsed
        assert parts.algorithm is None
        assert parts.notes

    @pytest.mark.parametrize(
        ("token", "algorithm", "hash_algorithm"),
        [
            ("SHA256withRSA/PSS", "RSA", "SHA-256"),
            ("SHA1withRSA/ISO9796-2", "RSA", "SHA-1"),
            ("SHA256withECDSA/CVC-ECDSA", "ECDSA", "SHA-256"),
        ],
    )
    def test_signature_with_encoding_suffix(
        self, token: str, algorithm: str, hash_algorithm: str
    ) -> None:
        """A bare `"/" in token` test forced these into the cipher-transformation
        production, leaving `algorithm="SHA256withRSA"` undecomposed and recording
        the signature encoding as a cipher mode."""
        parts = parse_composite(token)
        assert parts.algorithm == algorithm
        assert parts.hash_algorithm == hash_algorithm
        assert parts.usage_hint is CryptoUsage.SIGNATURE
        assert parts.grammar == "jca_signature_encoded"

    @pytest.mark.parametrize(
        ("token", "expected"),
        [
            ("SHA-512/256", "SHA-512/256"),
            ("SHA-512/224", "SHA-512/224"),
            ("SHA512/256", "SHA-512/256"),
        ],
    )
    def test_truncated_sha2_is_one_digest_not_a_transformation(
        self, token: str, expected: str
    ) -> None:
        """SHA-512/256 is a single NIST digest. The transformation rule truncated it
        to SHA-512 and recorded "256" as a cipher mode -- a fabricated field."""
        parts = parse_composite(token)
        assert parts.algorithm == expected
        assert parts.mode is None
        assert parts.usage_hint is CryptoUsage.HASHING

    def test_hmac_over_a_truncated_digest(self) -> None:
        parts = parse_composite("HmacSHA512/224")
        assert parts.algorithm == "HMAC"
        assert parts.hash_algorithm == "SHA-512/224"
        assert parts.usage_hint is CryptoUsage.MAC
        assert parts.mode is None

    @pytest.mark.parametrize("token", ["Poly1305", "Poly1305-AES", "poly1305"])
    def test_poly1305_is_a_whole_primitive_name(self, token: str) -> None:
        """Treating `Poly` as a MAC constructor prefix split the name into
        `algorithm="Poly"` plus a fabricated `hash_algorithm="1305"`."""
        parts = parse_composite(token)
        assert parts.algorithm == "Poly1305"
        assert parts.hash_algorithm is None
        assert parts.usage_hint is CryptoUsage.MAC

    def test_cipher_transformations_are_unaffected(self) -> None:
        """The signature and digest guards must not disturb genuine transformations."""
        for token, algorithm, mode in (
            ("AES/GCM/NoPadding", "AES", "GCM"),
            ("AES/CBC/PKCS5Padding", "AES", "CBC"),
            ("DESede/CBC/PKCS5Padding", "DESede", "CBC"),
            ("RSA/ECB/OAEPWithSHA-256AndMGF1Padding", "RSA", "ECB"),
        ):
            parts = parse_composite(token)
            assert parts.algorithm == algorithm, token
            assert parts.mode == mode, token
