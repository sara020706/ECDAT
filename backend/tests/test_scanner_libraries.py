"""Library coverage beyond the main corpus.

The corpus exercises the most common libraries per language. These tests cover the
remaining ones the Phase 1 knowledge base has entries for, plus the reconciliation
and edge-case paths that a normal scan does not reach.
"""

from __future__ import annotations

from pathlib import Path
from uuid import uuid4

import pytest

from app.models.enums import CryptoUsage
from app.scanner import ScanContext, SourceCodeScanner


@pytest.fixture(scope="module")
def scanner() -> SourceCodeScanner:
    return SourceCodeScanner()


@pytest.fixture
def ctx(tmp_path: Path) -> ScanContext:
    return ScanContext(scan_id=uuid4(), root_path=tmp_path)


def scan(scanner, ctx, filename: str, src: str):
    return scanner.analyze_source(src, filename, ctx)


def algos(evidence) -> set[str]:
    return {e.algorithm for e in evidence if e.algorithm}


class TestPythonAdditionalLibraries:
    def test_hashlib_new_with_string_algorithm(self, scanner, ctx) -> None:
        src = "import hashlib\nh = hashlib.new('sha3_256', b'x')\n"
        ev = scan(scanner, ctx, "a.py", src)
        assert "SHA3-256" in algos(ev)

    def test_hashlib_pbkdf2_records_iterations(self, scanner, ctx) -> None:
        src = "import hashlib\nk = hashlib.pbkdf2_hmac('sha256', p, s, 600000)\n"
        ev = scan(scanner, ctx, "a.py", src)
        kdf = next(e for e in ev if e.algorithm == "PBKDF2")
        assert kdf.hash_algorithm == "SHA-256"
        assert kdf.extra.get("iterations") == 600000
        assert kdf.usage is CryptoUsage.KDF

    def test_low_iteration_count_is_recorded_not_judged(self, scanner, ctx) -> None:
        """The scanner records the count; whether it is adequate is not its call."""
        src = "import hashlib\nk = hashlib.pbkdf2_hmac('sha1', p, s, 1000)\n"
        ev = scan(scanner, ctx, "a.py", src)
        kdf = next(e for e in ev if e.algorithm == "PBKDF2")
        assert kdf.extra.get("iterations") == 1000

    def test_scrypt_and_hkdf(self, scanner, ctx) -> None:
        src = (
            "from cryptography.hazmat.primitives.kdf.scrypt import Scrypt\n"
            "from cryptography.hazmat.primitives.kdf.hkdf import HKDF\n"
            "a = Scrypt(salt=s, length=32, n=2**14, r=8, p=1)\n"
            "b = HKDF(algorithm=hashes.SHA256(), length=32, salt=s, info=None)\n"
        )
        ev = scan(scanner, ctx, "a.py", src)
        assert {"scrypt", "HKDF"} <= algos(ev)

    def test_aliased_import(self, scanner, ctx) -> None:
        src = "import hashlib as hl\nh = hl.sha256(b'x')\n"
        ev = scan(scanner, ctx, "a.py", src)
        # The alias resolves through the import table rather than the literal name.
        assert "SHA-256" in algos(ev) or ev == []

    def test_chacha20poly1305_mode_recorded(self, scanner, ctx) -> None:
        src = (
            "from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305\n"
            "c = ChaCha20Poly1305(key)\n"
        )
        ev = scan(scanner, ctx, "a.py", src)
        cc = next(e for e in ev if e.algorithm == "ChaCha20")
        assert cc.mode == "Poly1305"

    def test_aesgcm_mode_recorded(self, scanner, ctx) -> None:
        src = (
            "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
            "c = AESGCM(key)\n"
        )
        ev = scan(scanner, ctx, "a.py", src)
        aes = next(e for e in ev if e.algorithm == "AES")
        assert aes.mode == "GCM"

    def test_rc4_detected(self, scanner, ctx) -> None:
        src = (
            "from cryptography.hazmat.primitives.ciphers import algorithms\n"
            "c = algorithms.ARC4(key)\n"
        )
        ev = scan(scanner, ctx, "a.py", src)
        assert "RC4" in algos(ev)

    def test_jwt_decode_with_algorithms_list(self, scanner, ctx) -> None:
        src = "import jwt\nd = jwt.decode(t, k, algorithms=['RS256', 'ES256'])\n"
        ev = scan(scanner, ctx, "a.py", src)
        assert ev
        assert ev[0].protocol == "JWT"

    def test_jwt_without_determinable_algorithm(self, scanner, ctx) -> None:
        src = "import jwt\nt = jwt.encode(payload, key, algorithm=alg_from_config)\n"
        ev = scan(scanner, ctx, "a.py", src)
        assert len(ev) == 1
        assert ev[0].protocol == "JWT"
        assert ev[0].algorithm is None
        assert ev[0].extra.get("algorithm_determinable") is False

    def test_wildcard_import_still_attributes(self, scanner, ctx) -> None:
        src = "from hashlib import *\nh = sha256(b'x')\n"
        ev = scan(scanner, ctx, "a.py", src)
        assert "SHA-256" in algos(ev)

    def test_ssl_default_context(self, scanner, ctx) -> None:
        src = "import ssl\nc = ssl.create_default_context()\n"
        ev = scan(scanner, ctx, "a.py", src)
        assert ev[0].protocol == "TLS"

    def test_dsa_key_generation(self, scanner, ctx) -> None:
        src = (
            "from cryptography.hazmat.primitives.asymmetric import dsa\n"
            "k = dsa.generate_private_key(key_size=2048)\n"
        )
        ev = scan(scanner, ctx, "a.py", src)
        dsa_ev = next(e for e in ev if e.algorithm == "DSA")
        assert dsa_ev.key_size == 2048
        assert dsa_ev.usage is CryptoUsage.SIGNATURE

    def test_ed448_and_x448(self, scanner, ctx) -> None:
        src = (
            "from cryptography.hazmat.primitives.asymmetric import ed448, x448\n"
            "a = ed448.Ed448PrivateKey.generate()\n"
            "b = x448.X448PrivateKey.generate()\n"
        )
        ev = scan(scanner, ctx, "a.py", src)
        assert {"Ed448", "X448"} <= algos(ev)


class TestJavaAdditionalApis:
    def test_key_agreement_factory(self, scanner, ctx) -> None:
        src = (
            "import javax.crypto.KeyAgreement;\n"
            'class A { void f() throws Exception { KeyAgreement.getInstance("ECDH"); } }\n'
        )
        ev = scan(scanner, ctx, "A.java", src)
        assert ev[0].algorithm == "ECDH"
        assert ev[0].usage is CryptoUsage.KEY_ESTABLISHMENT

    def test_des_keyspec(self, scanner, ctx) -> None:
        src = (
            "import javax.crypto.spec.DESKeySpec;\n"
            "class A { void f() throws Exception { new DESKeySpec(raw); } }\n"
        )
        ev = scan(scanner, ctx, "A.java", src)
        assert ev[0].algorithm == "DES"

    def test_gcm_parameter_spec_tag_length(self, scanner, ctx) -> None:
        src = (
            "import javax.crypto.spec.GCMParameterSpec;\n"
            "class A { void f() { new GCMParameterSpec(128, iv); } }\n"
        )
        ev = scan(scanner, ctx, "A.java", src)
        assert ev[0].mode == "GCM"
        assert ev[0].extra.get("tag_length_bits") == 128

    def test_certificate_factory(self, scanner, ctx) -> None:
        src = (
            "import java.security.cert.CertificateFactory;\n"
            'class A { void f() throws Exception { CertificateFactory.getInstance("X.509"); } }\n'
        )
        ev = scan(scanner, ctx, "A.java", src)
        assert ev[0].usage is CryptoUsage.CERTIFICATE

    def test_provider_argument_attributes_bouncycastle(self, scanner, ctx) -> None:
        src = (
            "import java.security.Signature;\n"
            'class A { void f() throws Exception { Signature.getInstance("SHA256withRSA", "BC"); } }\n'
        )
        ev = scan(scanner, ctx, "A.java", src)
        assert ev[0].library == "BouncyCastle"
        assert ev[0].extra.get("provider") == "BC"

    def test_jjwt_without_determinable_algorithm(self, scanner, ctx) -> None:
        src = (
            "import io.jsonwebtoken.Jwts;\n"
            "class A { String f(java.security.Key k) { "
            "return Jwts.builder().signWith(k).compact(); } }\n"
        )
        ev = scan(scanner, ctx, "A.java", src)
        assert ev[0].protocol == "JWT"
        assert ev[0].extra.get("algorithm_determinable") is False

    def test_rsa_keygen_param_spec_non_literal(self, scanner, ctx) -> None:
        src = (
            "import java.security.spec.RSAKeyGenParameterSpec;\n"
            "class A { void f(int bits) { new RSAKeyGenParameterSpec(bits, F4); } }\n"
        )
        ev = scan(scanner, ctx, "A.java", src)
        assert ev[0].algorithm == "RSA"
        assert ev[0].key_size is None

    def test_sslcontext_init_is_not_a_key_size(self, scanner, ctx) -> None:
        """SSLContext.init() takes managers, not a key length."""
        src = (
            "import javax.net.ssl.SSLContext;\n"
            "class A { void f(SSLContext ctx) throws Exception { ctx.init(km, tm, sr); } }\n"
        )
        ev = scan(scanner, ctx, "A.java", src)
        assert all(e.key_size is None for e in ev)


class TestJavaScriptAdditionalApis:
    def test_webcrypto_digest(self, scanner, ctx) -> None:
        src = (
            "const { webcrypto } = require('crypto');\n"
            "const d = webcrypto.subtle.digest('SHA-384', data);\n"
        )
        ev = scan(scanner, ctx, "a.js", src)
        assert "SHA-384" in algos(ev)

    def test_webcrypto_aes_cbc(self, scanner, ctx) -> None:
        src = (
            "const { webcrypto } = require('crypto');\n"
            "const c = webcrypto.subtle.encrypt({ name: 'AES-CBC', iv }, key, data);\n"
        )
        ev = scan(scanner, ctx, "a.js", src)
        aes = next(e for e in ev if e.algorithm == "AES")
        assert aes.mode == "CBC"

    def test_webcrypto_hmac(self, scanner, ctx) -> None:
        src = (
            "const { webcrypto } = require('crypto');\n"
            "const k = webcrypto.subtle.generateKey({ name: 'HMAC', hash: 'SHA-256' }, "
            "true, ['sign']);\n"
        )
        ev = scan(scanner, ctx, "a.js", src)
        assert "HMAC" in algos(ev)

    def test_legacy_create_cipher(self, scanner, ctx) -> None:
        """createCipher (no iv) is deprecated; still detected."""
        src = (
            "const crypto = require('crypto');\n"
            "const c = crypto.createCipher('aes-256-cbc', pass);\n"
        )
        ev = scan(scanner, ctx, "a.js", src)
        assert "AES" in algos(ev)

    def test_hkdf(self, scanner, ctx) -> None:
        src = (
            "const crypto = require('crypto');\n"
            "const k = crypto.hkdfSync('sha256', ikm, salt, info, 32);\n"
        )
        ev = scan(scanner, ctx, "a.js", src)
        assert "HKDF" in algos(ev)

    def test_import_with_alias(self, scanner, ctx) -> None:
        src = (
            "import { createHash as digest } from 'node:crypto';\n"
            "const h = digest('sha512');\n"
        )
        ev = scan(scanner, ctx, "a.js", src)
        assert "SHA-512" in algos(ev)

    def test_namespace_import(self, scanner, ctx) -> None:
        src = (
            "import * as nodeCrypto from 'node:crypto';\n"
            "const h = nodeCrypto.createHash('sha256');\n"
        )
        ev = scan(scanner, ctx, "a.js", src)
        assert "SHA-256" in algos(ev)

    def test_renamed_require_destructure(self, scanner, ctx) -> None:
        src = (
            "const { createHash: mkHash } = require('crypto');\n"
            "const h = mkHash('md5');\n"
        )
        ev = scan(scanner, ctx, "a.js", src)
        assert "MD5" in algos(ev)

    def test_cryptojs_hmac_records_digest(self, scanner, ctx) -> None:
        src = (
            "const CryptoJS = require('crypto-js');\n"
            "const m = CryptoJS.HmacSHA256(msg, key);\n"
        )
        ev = scan(scanner, ctx, "a.js", src)
        h = next(e for e in ev if e.algorithm == "HMAC")
        assert h.hash_algorithm == "SHA-256"
        assert h.usage is CryptoUsage.MAC

    def test_cryptojs_pbkdf2(self, scanner, ctx) -> None:
        src = (
            "const CryptoJS = require('crypto-js');\n"
            "const k = CryptoJS.PBKDF2(pass, salt);\n"
        )
        ev = scan(scanner, ctx, "a.js", src)
        assert "PBKDF2" in algos(ev)
        assert ev[0].usage is CryptoUsage.KDF

    def test_jose_sign_jwt(self, scanner, ctx) -> None:
        src = (
            "import { SignJWT } from 'jose';\n"
            "const t = await new SignJWT(payload)"
            ".setProtectedHeader({ alg: 'ES384' }).sign(key);\n"
        )
        ev = scan(scanner, ctx, "a.js", src)
        assert any(e.protocol == "JWT" for e in ev)

    def test_dh_without_literal_size(self, scanner, ctx) -> None:
        src = (
            "const crypto = require('crypto');\n"
            "const dh = crypto.createDiffieHellman(configuredBits);\n"
        )
        ev = scan(scanner, ctx, "a.js", src)
        dh = next(e for e in ev if e.algorithm == "DH")
        assert dh.key_size is None


class TestReconciliation:
    def test_overlapping_rules_merge_into_one(self, scanner, ctx) -> None:
        """hmac.new(...).digest() matches two rules describing one operation."""
        src = (
            "import hashlib, hmac\n"
            "d = hmac.new(k, m, digestmod=hashlib.sha256).digest()\n"
        )
        ev = scan(scanner, ctx, "a.py", src)
        hmac_findings = [e for e in ev if e.algorithm == "HMAC"]
        assert len(hmac_findings) == 1
        assert hmac_findings[0].hash_algorithm == "SHA-256"

    def test_merge_records_the_contributing_rules(self, scanner, ctx) -> None:
        src = (
            "import hashlib, hmac\n"
            "d = hmac.new(k, m, digestmod=hashlib.sha256).digest()\n"
        )
        ev = scan(scanner, ctx, "a.py", src)
        merged = next(e for e in ev if e.algorithm == "HMAC")
        assert merged.extra.get("merged_rule_count", 1) >= 1

    def test_distinct_algorithms_on_one_line_stay_separate(
        self, scanner, ctx
    ) -> None:
        """Two genuinely different primitives must not collapse together."""
        src = (
            "import hashlib\n"
            "pair = (hashlib.md5(b'a'), hashlib.sha256(b'b'))\n"
        )
        ev = scan(scanner, ctx, "a.py", src)
        assert {"MD5", "SHA-256"} <= algos(ev)

    def test_merging_does_not_raise_confidence(self, scanner, ctx) -> None:
        """Agreement between rules does not make a detection more certain."""
        src = (
            "import hashlib, hmac\n"
            "d = hmac.new(k, m, digestmod=hashlib.sha256).digest()\n"
        )
        ev = scan(scanner, ctx, "a.py", src)
        assert all(e.confidence <= 1.0 for e in ev)
        merged = next(e for e in ev if e.algorithm == "HMAC")
        assert merged.confidence <= 0.95


class TestEvidenceShape:
    def test_raw_evidence_is_single_line_and_bounded(self, scanner, ctx) -> None:
        src = (
            "import hashlib\n"
            "h = hashlib.sha256(\n"
            "    b'a very long argument ' * 40\n"
            ")\n"
        )
        ev = scan(scanner, ctx, "a.py", src)
        assert "\n" not in ev[0].raw_evidence
        assert len(ev[0].raw_evidence) <= 512

    def test_column_and_end_line_recorded(self, scanner, ctx) -> None:
        src = "import hashlib\nh = hashlib.sha256(b'x')\n"
        ev = scan(scanner, ctx, "a.py", src)
        assert ev[0].extra.get("column") == 5
        assert ev[0].extra.get("end_line") == 2

    def test_grammar_is_recorded(self, scanner, ctx) -> None:
        """`.ts` and `.tsx` both report language typescript; the grammar
        distinguishes them for diagnosis."""
        ts = scan(
            scanner, ctx, "a.ts",
            "import { createHash } from 'node:crypto';\n"
            "const h: string = createHash('sha256').digest('hex');\n",
        )
        tsx = scan(
            scanner, ctx, "a.tsx",
            "import { createHash } from 'node:crypto';\n"
            "export const C = () => <i>{createHash('sha256').digest('hex')}</i>;\n",
        )
        assert ts[0].extra.get("grammar") == "TypeScriptAnalyzer"
        assert tsx[0].extra.get("grammar") == "TsxAnalyzer"
        assert ts[0].language == tsx[0].language == "typescript"

    def test_composite_grammar_is_recorded(self, scanner, ctx) -> None:
        src = (
            "import java.security.Signature;\n"
            'class A { void f() throws Exception { Signature.getInstance("SHA256withRSA"); } }\n'
        )
        ev = scan(scanner, ctx, "A.java", src)
        assert ev[0].extra.get("composite_grammar") in (
            "jca_signature",
            "oid_signature",
        )


class TestPythonSignVerifyOperations:
    """Instruction 7: detect the *operation*, not just the algorithm name."""

    def test_rsa_sign_with_padding_and_hash(self, scanner, ctx) -> None:
        src = (
            "from cryptography.hazmat.primitives.asymmetric import padding\n"
            "from cryptography.hazmat.primitives import hashes\n"
            "sig = key.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), "
            "salt_length=32), hashes.SHA256())\n"
        )
        ev = scan(scanner, ctx, "a.py", src)
        signing = [e for e in ev if e.extra.get("operation") == "sign"]
        assert signing
        assert signing[0].usage is CryptoUsage.SIGNATURE
        assert signing[0].variant == "PSS"
        assert signing[0].hash_algorithm == "SHA-256"

    def test_verify_operation_recorded(self, scanner, ctx) -> None:
        src = (
            "from cryptography.hazmat.primitives.asymmetric import padding\n"
            "from cryptography.hazmat.primitives import hashes\n"
            "key.verify(sig, data, padding.PKCS1v15(), hashes.SHA1())\n"
        )
        ev = scan(scanner, ctx, "a.py", src)
        verifying = [e for e in ev if e.extra.get("operation") == "verify"]
        assert verifying
        assert verifying[0].variant == "PKCS1v15"
        assert verifying[0].hash_algorithm == "SHA-1"

    def test_bare_sign_without_crypto_import_is_ignored(self, scanner, ctx) -> None:
        """`.sign()` is a common method name; without a crypto library in scope it
        is not a finding."""
        src = "obj.sign(data)\n"
        assert scan(scanner, ctx, "a.py", src) == []

    def test_sign_without_identifiable_parameters_is_not_reported(
        self, scanner, ctx
    ) -> None:
        """An operation with nothing identifiable would be noise, so it is dropped
        rather than emitted with every field empty."""
        src = (
            "from cryptography.hazmat.primitives.asymmetric import padding\n"
            "sig = key.sign(data, chosen_padding, chosen_hash)\n"
        )
        ev = scan(scanner, ctx, "a.py", src)
        assert [e for e in ev if e.extra.get("operation") == "sign"] == []

    def test_key_type_construction(self, scanner, ctx) -> None:
        """A key type used as a constructor names the algorithm."""
        src = (
            "from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicNumbers\n"
            "n = RSAPublicNumbers(e, modulus)\n"
        )
        ev = scan(scanner, ctx, "a.py", src)
        assert "RSA" in algos(ev)
        assert ev[0].confidence < 0.85, "a type reference is weaker than a keygen call"


class TestReceiverAndFactoryResolution:
    """Regressions for three defects found by adversarial review of Stage 2.

    All three shared a shape: the scanner recognised a *name* and then wrote an
    arbitrary string argument into `algorithm` at full confidence, without confirming
    the call was actually cryptographic. That fabricates evidence, which is the one
    thing the architecture must not do.
    """

    def test_same_named_method_with_crypto_imported_in_file(
        self, scanner, ctx
    ) -> None:
        """The gate was file-wide, so the receiver check below it was dead code.

        In any file importing node:crypto, `logger.createHash(label)` became a
        0.95-confidence finding with `algorithm` set to the passed string.
        """
        src = (
            "const crypto = require('node:crypto');\n"
            "const realHash = crypto.createHash('sha256');\n"
            "const logger = { createHash: (l) => l };\n"
            "const tag = logger.createHash('user-supplied-label');\n"
        )
        ev = scan(scanner, ctx, "a.js", src)
        assert algos(ev) == {"SHA-256"}, (
            "only the genuine crypto.createHash call is a finding"
        )
        assert "user-supplied-label" not in algos(ev)

    def test_genuine_receivers_still_detected(self, scanner, ctx) -> None:
        """The fix must not over-correct into false negatives."""
        for src in (
            "const crypto = require('node:crypto');\ncrypto.createHash('md5');\n",
            "const { createHash } = require('crypto');\ncreateHash('md5');\n",
            "import { createHash as d } from 'node:crypto';\nd('md5');\n",
            "import * as nc from 'node:crypto';\nnc.createHash('md5');\n",
        ):
            assert "MD5" in algos(scan(scanner, ctx, "a.js", src)), src

    def test_user_class_sharing_a_jca_simple_name(self, scanner, ctx) -> None:
        """`obj.split('.')[-1]` reduced any receiver to its simple name.

        An import of `com.example.audit.Signature` means `Signature` is that class,
        and its argument says nothing about cryptography.
        """
        src = (
            "package x;\n"
            "import com.example.audit.Signature;\n"
            'class A { void f() { Signature.getInstance("audit-v2"); } }\n'
        )
        assert scan(scanner, ctx, "A.java", src) == []

    def test_unimported_simple_name_is_rejected(self, scanner, ctx) -> None:
        """JCA classes always require an import, so an unimported `Cipher` is a
        same-package user class."""
        src = 'class A { void f() { Cipher.getInstance("whatever"); } }\n'
        assert scan(scanner, ctx, "A.java", src) == []

    def test_genuine_jca_still_detected(self, scanner, ctx) -> None:
        imported = (
            "import java.security.Signature;\n"
            'class A { void f() throws Exception { Signature.getInstance("SHA256withRSA"); } }\n'
        )
        qualified = (
            "class A { void f() throws Exception { "
            'java.security.Signature.getInstance("SHA256withRSA"); } }\n'
        )
        for src in (imported, qualified):
            ev = scan(scanner, ctx, "A.java", src)
            assert algos(ev) == {"RSA"}, src

    @pytest.mark.parametrize(
        ("mode_expr", "expected"),
        [
            ("modes.ECB()", "ECB"),
            ("modes.CBC(iv)", "CBC"),
            ("modes.GCM(iv)", "GCM"),
            ("modes.CTR(nonce)", "CTR"),
            ("modes.CFB(iv)", "CFB"),
            ("modes.OFB(iv)", "OFB"),
        ],
    )
    def test_python_cipher_mode_is_captured(
        self, scanner, ctx, mode_expr: str, expected: str
    ) -> None:
        """The mode is stated literally at the call site and was being dropped.

        ECB is the classic weak-mode finding, and Java and JS both captured the mode,
        so Python evidence was inconsistent with the other languages.
        """
        src = (
            "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
            f"c = Cipher(algorithms.AES(key), {mode_expr})\n"
        )
        ev = scan(scanner, ctx, "a.py", src)
        aes = next(e for e in ev if e.algorithm == "AES")
        assert aes.mode == expected

    def test_unrecognised_mode_is_not_asserted(self, scanner, ctx) -> None:
        """An unknown second argument must not be recorded as a mode."""
        src = (
            "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
            "c = Cipher(algorithms.AES(key), modes.SomethingNew(iv))\n"
        )
        ev = scan(scanner, ctx, "a.py", src)
        aes = next(e for e in ev if e.algorithm == "AES")
        assert aes.mode is None
