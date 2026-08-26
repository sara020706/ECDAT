"""Source-code scanner tests, per language.

Each language is tested independently (instruction 10), because sharing detection
logic across grammars is exactly the kind of assumption that hides a defect -- the
TypeScript grammar had to be verified separately for the same reason.

Every test drives the real analyzer through ``analyze_source``, which is the same code
path a repository scan uses. No parallel test-only implementation.
"""

from __future__ import annotations

from pathlib import Path
from uuid import uuid4

import pytest

from app.models.enums import CryptoUsage, DetectionMethod, SourceType
from app.models.evidence import CryptoEvidence
from app.scanner import ScanContext, SourceCodeScanner
from app.scanner.languages import detect_language, looks_like_text


@pytest.fixture(scope="module")
def scanner() -> SourceCodeScanner:
    return SourceCodeScanner()


@pytest.fixture
def ctx(tmp_path: Path) -> ScanContext:
    return ScanContext(scan_id=uuid4(), root_path=tmp_path, component="test")


def scan_source(
    scanner: SourceCodeScanner, ctx: ScanContext, filename: str, source: str
) -> list[CryptoEvidence]:
    return scanner.analyze_source(source, filename, ctx)


def algorithms(evidence: list[CryptoEvidence]) -> set[str]:
    return {e.algorithm for e in evidence if e.algorithm}


def find(evidence: list[CryptoEvidence], algorithm: str) -> CryptoEvidence | None:
    for e in evidence:
        if e.algorithm == algorithm:
            return e
    return None


# =============================================================================
# Python
# =============================================================================
class TestPythonScanner:
    def test_rsa_keygen_with_literal_key_size(self, scanner, ctx) -> None:
        src = (
            "from cryptography.hazmat.primitives.asymmetric import rsa\n"
            "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        )
        ev = scan_source(scanner, ctx, "a.py", src)
        rsa_ev = find(ev, "RSA")
        assert rsa_ev is not None
        assert rsa_ev.key_size == 2048
        assert rsa_ev.language == "python"
        assert rsa_ev.detection_method is DetectionMethod.AST
        assert rsa_ev.source_type is SourceType.SOURCE_CODE

    def test_ecdsa_curve_implies_key_size(self, scanner, ctx) -> None:
        src = (
            "from cryptography.hazmat.primitives.asymmetric import ec\n"
            "key = ec.generate_private_key(ec.SECP384R1())\n"
        )
        ev = scan_source(scanner, ctx, "a.py", src)
        ecdsa = find(ev, "ECDSA")
        assert ecdsa is not None
        assert ecdsa.curve == "P-384"
        assert ecdsa.key_size == 384
        assert "implied by curve" in str(ecdsa.extra.get("key_size_source"))

    def test_hashlib_digests(self, scanner, ctx) -> None:
        src = (
            "import hashlib\n"
            "a = hashlib.md5(b'x')\n"
            "b = hashlib.sha1(b'x')\n"
            "c = hashlib.sha256(b'x')\n"
            "d = hashlib.sha3_512(b'x')\n"
        )
        ev = scan_source(scanner, ctx, "a.py", src)
        assert {"MD5", "SHA-1", "SHA-256", "SHA3-512"} <= algorithms(ev)
        assert all(e.usage is CryptoUsage.HASHING for e in ev)

    def test_hmac_recovers_inner_digest(self, scanner, ctx) -> None:
        src = (
            "import hashlib, hmac\n"
            "m = hmac.new(key, msg, digestmod=hashlib.sha256)\n"
        )
        ev = scan_source(scanner, ctx, "a.py", src)
        h = find(ev, "HMAC")
        assert h is not None
        assert h.hash_algorithm == "SHA-256"
        assert h.usage is CryptoUsage.MAC

    def test_jwt_algorithm_decomposed(self, scanner, ctx) -> None:
        src = "import jwt\nt = jwt.encode(payload, key, algorithm='RS256')\n"
        ev = scan_source(scanner, ctx, "a.py", src)
        rsa_ev = find(ev, "RSA")
        assert rsa_ev is not None
        assert rsa_ev.hash_algorithm == "SHA-256"
        assert rsa_ev.protocol == "JWT"
        assert rsa_ev.extra.get("raw_algorithm_token") == "RS256"

    def test_symmetric_cipher(self, scanner, ctx) -> None:
        src = (
            "from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes\n"
            "c = Cipher(algorithms.TripleDES(key), modes.CBC(iv))\n"
        )
        ev = scan_source(scanner, ctx, "a.py", src)
        assert "3DES" in algorithms(ev)

    def test_multi_role_algorithm_leaves_usage_unset(self, scanner, ctx) -> None:
        """RSA serves signature, key establishment and encryption.

        Generating an RSA key says nothing about which. Guessing would change the
        migration target, so the role must stay unset for the risk engine to flag.
        """
        src = (
            "from cryptography.hazmat.primitives.asymmetric import rsa\n"
            "k = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        )
        ev = scan_source(scanner, ctx, "a.py", src)
        rsa_ev = find(ev, "RSA")
        assert rsa_ev is not None
        assert rsa_ev.usage is None

    def test_single_role_algorithm_infers_usage(self, scanner, ctx) -> None:
        src = (
            "from cryptography.hazmat.primitives.asymmetric import x25519\n"
            "k = x25519.X25519PrivateKey.generate()\n"
        )
        ev = scan_source(scanner, ctx, "a.py", src)
        x = find(ev, "X25519")
        assert x is not None
        assert x.usage is CryptoUsage.KEY_ESTABLISHMENT

    def test_non_literal_key_size_stays_none(self, scanner, ctx) -> None:
        """Instruction 5: unknown rather than invented."""
        src = (
            "from cryptography.hazmat.primitives.asymmetric import rsa\n"
            "k = rsa.generate_private_key(public_exponent=65537, key_size=CONFIGURED)\n"
        )
        ev = scan_source(scanner, ctx, "a.py", src)
        rsa_ev = find(ev, "RSA")
        assert rsa_ev is not None
        assert rsa_ev.key_size is None
        assert "non-literal" in str(rsa_ev.extra.get("key_size_source"))

    def test_tls_context_claims_no_algorithm(self, scanner, ctx) -> None:
        """A TLS call site does not reveal the negotiated suite."""
        src = "import ssl\nc = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\n"
        ev = scan_source(scanner, ctx, "a.py", src)
        assert len(ev) == 1
        assert ev[0].protocol == "TLS"
        assert ev[0].algorithm is None

    def test_source_location_is_accurate(self, scanner, ctx) -> None:
        src = "import hashlib\n\n\nh = hashlib.sha256(b'x')\n"
        ev = scan_source(scanner, ctx, "pkg/mod.py", src)
        assert len(ev) == 1
        assert ev[0].line == 4
        assert ev[0].file_path == "pkg/mod.py"
        assert ev[0].locator == "pkg/mod.py:4"
        assert ev[0].extra.get("column") == 5


# =============================================================================
# Java
# =============================================================================
class TestJavaScanner:
    def test_sha256_with_rsa_end_to_end(self, scanner, ctx) -> None:
        """The Stage 1 defect, through the real Java analyzer."""
        src = (
            "import java.security.Signature;\n"
            "class A { void f() throws Exception {\n"
            '  Signature s = Signature.getInstance("SHA256withRSA");\n'
            "} }\n"
        )
        ev = scan_source(scanner, ctx, "A.java", src)
        assert len(ev) == 1
        assert ev[0].algorithm == "RSA", "must be RSA, not SHA-256"
        assert ev[0].hash_algorithm == "SHA-256"
        assert ev[0].usage is CryptoUsage.SIGNATURE
        assert ev[0].extra.get("raw_algorithm_token") == "SHA256withRSA"
        assert "SHA256withRSA" in ev[0].raw_evidence

    def test_cipher_transformation_decomposed(self, scanner, ctx) -> None:
        src = (
            "import javax.crypto.Cipher;\n"
            'class A { void f() throws Exception { Cipher.getInstance("AES/GCM/NoPadding"); } }\n'
        )
        ev = scan_source(scanner, ctx, "A.java", src)
        assert len(ev) == 1
        assert ev[0].algorithm == "AES"
        assert ev[0].mode == "GCM"
        assert ev[0].usage is CryptoUsage.ENCRYPTION

    def test_triple_des_transformation(self, scanner, ctx) -> None:
        src = (
            "import javax.crypto.Cipher;\n"
            'class A { void f() throws Exception { Cipher.getInstance("DESede/CBC/PKCS5Padding"); } }\n'
        )
        ev = scan_source(scanner, ctx, "A.java", src)
        assert ev[0].algorithm == "DESede"

    def test_key_size_linked_across_statements(self, scanner, ctx) -> None:
        """KeyPairGenerator names the algorithm and sets the size separately."""
        src = (
            "import java.security.KeyPairGenerator;\n"
            "class A { void f() throws Exception {\n"
            '  KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\n'
            "  g.initialize(3072);\n"
            "} }\n"
        )
        ev = scan_source(scanner, ctx, "A.java", src)
        rsa_ev = find(ev, "RSA")
        assert rsa_ev is not None
        assert rsa_ev.key_size == 3072
        assert "initialize(3072)" in str(rsa_ev.extra.get("key_size_source"))

    def test_key_size_scoped_per_method(self, scanner, ctx) -> None:
        """The same variable name in two methods must not cross-contaminate.

        Regression: file-wide name scoping saw a conflict and abandoned the link
        entirely, so neither key size was recovered.
        """
        src = (
            "import java.security.KeyPairGenerator;\n"
            "class A {\n"
            '  void a() throws Exception { KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(2048); }\n'
            '  void b() throws Exception { KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(4096); }\n'
            "}\n"
        )
        ev = scan_source(scanner, ctx, "A.java", src)
        sizes = sorted(e.key_size for e in ev if e.algorithm == "RSA")
        assert sizes == [2048, 4096]

    def test_ec_curve_spec(self, scanner, ctx) -> None:
        src = (
            "import java.security.spec.ECGenParameterSpec;\n"
            'class A { void f() { new ECGenParameterSpec("secp384r1"); } }\n'
        )
        ev = scan_source(scanner, ctx, "A.java", src)
        assert ev[0].curve == "P-384"
        assert ev[0].key_size == 384

    def test_mac_and_kdf(self, scanner, ctx) -> None:
        src = (
            "import javax.crypto.Mac;\n"
            "import javax.crypto.SecretKeyFactory;\n"
            "class A { void f() throws Exception {\n"
            '  Mac.getInstance("HmacSHA256");\n'
            '  SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");\n'
            "} }\n"
        )
        ev = scan_source(scanner, ctx, "A.java", src)
        assert {"HMAC", "PBKDF2"} <= algorithms(ev)

    def test_runtime_algorithm_claims_nothing(self, scanner, ctx) -> None:
        """getInstance with a variable: the factory gives the role, not the algorithm."""
        src = (
            "import javax.crypto.Cipher;\n"
            "class A { void f(String t) throws Exception { Cipher.getInstance(t); } }\n"
        )
        ev = scan_source(scanner, ctx, "A.java", src)
        assert len(ev) == 1
        assert ev[0].algorithm is None
        assert ev[0].usage is CryptoUsage.ENCRYPTION
        assert ev[0].extra.get("algorithm_determinable") is False
        assert ev[0].confidence < 0.7

    def test_tls_version_recorded_without_algorithm(self, scanner, ctx) -> None:
        src = (
            "import javax.net.ssl.SSLContext;\n"
            'class A { void f() throws Exception { SSLContext.getInstance("TLSv1.3"); } }\n'
        )
        ev = scan_source(scanner, ctx, "A.java", src)
        assert ev[0].protocol == "TLS"
        assert ev[0].algorithm is None
        assert ev[0].extra.get("protocol_version") == "TLSv1.3"

    def test_bouncycastle_attribution(self, scanner, ctx) -> None:
        src = (
            "import org.bouncycastle.jce.provider.BouncyCastleProvider;\n"
            "import java.security.Signature;\n"
            'class A { void f() throws Exception { Signature.getInstance("SHA256withRSA"); } }\n'
        )
        ev = scan_source(scanner, ctx, "A.java", src)
        assert ev[0].library == "BouncyCastle"


# =============================================================================
# JavaScript
# =============================================================================
class TestJavaScriptScanner:
    def test_create_hash(self, scanner, ctx) -> None:
        src = (
            "const crypto = require('node:crypto');\n"
            "const h = crypto.createHash('sha256');\n"
        )
        ev = scan_source(scanner, ctx, "a.js", src)
        assert len(ev) == 1
        assert ev[0].algorithm == "SHA-256"
        assert ev[0].language == "javascript"
        assert ev[0].library == "node:crypto"

    def test_destructured_import(self, scanner, ctx) -> None:
        src = (
            "const { createHash } = require('node:crypto');\n"
            "const h = createHash('md5');\n"
        )
        ev = scan_source(scanner, ctx, "a.js", src)
        assert find(ev, "MD5") is not None

    def test_es_module_import(self, scanner, ctx) -> None:
        src = (
            "import { createHmac } from 'node:crypto';\n"
            "const m = createHmac('sha512', key);\n"
        )
        ev = scan_source(scanner, ctx, "a.js", src)
        h = find(ev, "HMAC")
        assert h is not None
        assert h.hash_algorithm == "SHA-512"

    def test_cipher_key_size_from_token(self, scanner, ctx) -> None:
        src = (
            "const crypto = require('crypto');\n"
            "const c = crypto.createCipheriv('aes-256-gcm', key, iv);\n"
        )
        ev = scan_source(scanner, ctx, "a.js", src)
        aes = find(ev, "AES")
        assert aes is not None
        assert aes.key_size == 256
        assert aes.mode == "GCM"

    def test_keygen_modulus_length(self, scanner, ctx) -> None:
        src = (
            "const { generateKeyPairSync } = require('crypto');\n"
            "const kp = generateKeyPairSync('rsa', { modulusLength: 4096 });\n"
        )
        ev = scan_source(scanner, ctx, "a.js", src)
        rsa_ev = find(ev, "RSA")
        assert rsa_ev is not None
        assert rsa_ev.key_size == 4096

    def test_ecdh_named_curve(self, scanner, ctx) -> None:
        src = (
            "const crypto = require('crypto');\n"
            "const e = crypto.createECDH('secp384r1');\n"
        )
        ev = scan_source(scanner, ctx, "a.js", src)
        ecdh = find(ev, "ECDH")
        assert ecdh is not None
        assert ecdh.curve == "P-384"
        assert ecdh.usage is CryptoUsage.KEY_ESTABLISHMENT

    def test_jwt_options_algorithm(self, scanner, ctx) -> None:
        src = (
            "const jwt = require('jsonwebtoken');\n"
            "const t = jwt.sign(payload, key, { algorithm: 'ES256' });\n"
        )
        ev = scan_source(scanner, ctx, "a.js", src)
        ecdsa = find(ev, "ECDSA")
        assert ecdsa is not None
        assert ecdsa.protocol == "JWT"

    def test_node_signer_is_not_a_jwt_finding(self, scanner, ctx) -> None:
        """Regression: `signer.sign(key)` was matched as a JWT operation merely
        because jsonwebtoken appeared among the file's imports."""
        src = (
            "const crypto = require('crypto');\n"
            "const jwt = require('jsonwebtoken');\n"
            "const signer = crypto.createSign('RSA-SHA256');\n"
            "signer.update(data);\n"
            "const sig = signer.sign(privateKey);\n"
        )
        ev = scan_source(scanner, ctx, "a.js", src)
        jwt_findings = [e for e in ev if e.protocol == "JWT"]
        assert jwt_findings == [], "signer.sign is node:crypto, not JWT"
        assert find(ev, "RSA") is not None

    def test_cryptojs_direct_digest(self, scanner, ctx) -> None:
        """Regression: `CryptoJS.MD5(x)` puts the algorithm last, not second-to-last."""
        src = (
            "const CryptoJS = require('crypto-js');\n"
            "const d = CryptoJS.MD5(message);\n"
            "const e = CryptoJS.SHA256(message);\n"
        )
        ev = scan_source(scanner, ctx, "a.js", src)
        assert {"MD5", "SHA-256"} <= algorithms(ev)

    def test_cryptojs_nested_call(self, scanner, ctx) -> None:
        src = (
            "const CryptoJS = require('crypto-js');\n"
            "const c = CryptoJS.AES.encrypt(msg, pass);\n"
        )
        ev = scan_source(scanner, ctx, "a.js", src)
        assert find(ev, "AES") is not None

    def test_uninvolved_module_is_not_detected(self, scanner, ctx) -> None:
        """The import table is what makes a same-named method a non-finding."""
        src = (
            "const helper = require('./helper');\n"
            "const h = helper.createHash('sha256');\n"
        )
        ev = scan_source(scanner, ctx, "a.js", src)
        assert ev == []


# =============================================================================
# TypeScript -- verified independently of JavaScript (instruction 1)
# =============================================================================
class TestTypeScriptScanner:
    TS_PREAMBLE = (
        "import { createHash, createSign, generateKeyPairSync } from 'node:crypto';\n"
        "interface Opts { readonly algorithm: 'sha256' | 'md5'; size?: number }\n"
        "type Pair = { pub: string; priv: string };\n"
        "enum Mode { Gcm = 'gcm', Cbc = 'cbc' }\n"
    )

    def test_ts_specific_syntax_does_not_break_detection(self, scanner, ctx) -> None:
        """The JavaScript grammar produces ERROR nodes on this file.

        If the analyzer silently fell back to the JS grammar, the crypto call inside
        the generic class method would be lost.
        """
        src = self.TS_PREAMBLE + (
            "export class Signer<T extends Opts> {\n"
            "  private readonly opts: T;\n"
            "  constructor(opts: T, private readonly id: string = 'x') { this.opts = opts; }\n"
            "  public digest<U extends string>(v: U): string {\n"
            "    return createHash('sha256').update(v).digest('hex');\n"
            "  }\n"
            "}\n"
        )
        ev = scan_source(scanner, ctx, "a.ts", src)
        assert find(ev, "SHA-256") is not None
        assert ev[0].language == "typescript"
        assert ev[0].extra.get("grammar") == "TypeScriptAnalyzer"

    def test_composite_token_in_typescript(self, scanner, ctx) -> None:
        src = self.TS_PREAMBLE + (
            "export function sign(p: string, k: string): Buffer {\n"
            "  const s = createSign('RSA-SHA256');\n"
            "  s.update(p);\n"
            "  return s.sign(k as string);\n"
            "}\n"
        )
        ev = scan_source(scanner, ctx, "a.ts", src)
        rsa_ev = find(ev, "RSA")
        assert rsa_ev is not None
        assert rsa_ev.hash_algorithm == "SHA-256"

    def test_key_size_in_typed_options(self, scanner, ctx) -> None:
        src = self.TS_PREAMBLE + (
            "export const gen = (): Pair =>\n"
            "  generateKeyPairSync('rsa', { modulusLength: 3072 }) as unknown as Pair;\n"
        )
        ev = scan_source(scanner, ctx, "a.ts", src)
        rsa_ev = find(ev, "RSA")
        assert rsa_ev is not None
        assert rsa_ev.key_size == 3072

    def test_assertion_signature_and_declare_module(self, scanner, ctx) -> None:
        """Syntax the JS grammar cannot parse at all, plus a real call."""
        src = (
            "import { createHash } from 'node:crypto';\n"
            "declare module 'ext' { export function f(s: string): string }\n"
            "export function assertKey(v: unknown): asserts v is string {\n"
            "  if (typeof v !== 'string') throw new TypeError('bad');\n"
            "}\n"
            "export const h = (s: string): string => createHash('sha512').update(s).digest('hex');\n"
        )
        ev = scan_source(scanner, ctx, "a.ts", src)
        assert find(ev, "SHA-512") is not None

    def test_webcrypto_options_object(self, scanner, ctx) -> None:
        src = (
            "import { webcrypto } from 'node:crypto';\n"
            "export async function gen(): Promise<CryptoKeyPair> {\n"
            "  return webcrypto.subtle.generateKey(\n"
            "    { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, hash: 'SHA-256' },\n"
            "    true, ['sign']) as Promise<CryptoKeyPair>;\n"
            "}\n"
        )
        ev = scan_source(scanner, ctx, "a.ts", src)
        rsa_ev = find(ev, "RSA")
        assert rsa_ev is not None
        assert rsa_ev.key_size == 2048
        assert rsa_ev.usage is CryptoUsage.SIGNATURE

    def test_declaration_files_are_skipped(self, scanner, ctx) -> None:
        """.d.ts files carry types only; scanning them produces noise."""
        assert detect_language(Path("types.d.ts")) is None


class TestTsxScanner:
    def test_jsx_plus_types(self, scanner, ctx) -> None:
        """TSX needs a third grammar: neither JS nor plain TS parses this."""
        src = (
            "import React, { useMemo } from 'react';\n"
            "import { createHash } from 'node:crypto';\n"
            "interface Props { readonly label: string }\n"
            "export const Badge: React.FC<Props> = ({ label }) => {\n"
            "  const d = useMemo<string>(() => createHash('md5').update(label).digest('hex'), [label]);\n"
            "  return <div className=\"b\"><span>{label}</span><code>{d}</code></div>;\n"
            "};\n"
        )
        ev = scan_source(scanner, ctx, "a.tsx", src)
        md5 = find(ev, "MD5")
        assert md5 is not None
        assert md5.language == "typescript"
        assert md5.extra.get("grammar") == "TsxAnalyzer"

    def test_generic_jsx_element(self, scanner, ctx) -> None:
        """`<Generic<string> ... />` is TSX-specific and trips other grammars."""
        src = (
            "import { createHmac } from 'node:crypto';\n"
            "function G<T extends string>({ v }: { v: T }) { return <code>{v}</code>; }\n"
            "export const C = () => {\n"
            "  const m = createHmac('sha256', k).update('x').digest('hex');\n"
            "  return <div><G<string> v={m} /></div>;\n"
            "};\n"
        )
        ev = scan_source(scanner, ctx, "a.tsx", src)
        assert find(ev, "HMAC") is not None


# =============================================================================
# False positives -- instruction 8
# =============================================================================
class TestFalsePositives:
    @pytest.mark.parametrize(
        ("filename", "source"),
        [
            (
                "a.py",
                "import hashlib\n"
                "# hashlib.md5(data)\n"
                '"""Docstring mentioning RSA, ECDSA and SHA256withRSA."""\n'
                "ALGORITHMS = ['RSA', 'AES/GCM/NoPadding', 'SHA256withRSA']\n"
                "rsa_owner = 'security-team'\n"
                "sha256_column = 'content_sha256'\n"
                "def connect_with_retry(n): return n > 0\n"
                "def sign_off(who): return who\n",
            ),
            (
                "A.java",
                "// Cipher.getInstance(\"AES/GCM/NoPadding\")\n"
                "class A {\n"
                '  static final String ALG = "SHA256withRSA";\n'
                '  static final String T = "DESede/CBC/PKCS5Padding";\n'
                "  String signOff(String who) { return who; }\n"
                "  boolean connectWithRetry(int n) { return n > 0; }\n"
                "}\n",
            ),
            (
                "a.js",
                "// crypto.createHash('md5')\n"
                "const LABELS = { RSA: 'RSA', SHA256withRSA: 'x' };\n"
                "const ALGS = ['RS256', 'ES256'];\n"
                "function signOff(who) { return who; }\n"
                "function connectWithRetry(n) { return n > 0; }\n",
            ),
            (
                "a.ts",
                "// createHash('sha256')\n"
                "export type Alg = 'RS256' | 'ES256' | 'SHA256withRSA';\n"
                "export interface P { readonly algorithm: Alg; rsaKeySize: number }\n"
                "export enum L { Rsa = 'RSA', Md5 = 'MD5' }\n"
                "export const signOff = (w: string): string => w;\n",
            ),
            (
                "a.tsx",
                "import React from 'react';\n"
                "// createHash('md5')\n"
                "export const C: React.FC<{ alg: 'RS256' }> = ({ alg }) => <span>{alg}</span>;\n",
            ),
        ],
    )
    def test_names_without_usage_produce_nothing(
        self, scanner, ctx, filename: str, source: str
    ) -> None:
        assert scan_source(scanner, ctx, filename, source) == []

    def test_same_named_method_on_unrelated_object(self, scanner, ctx) -> None:
        """The trap: node:crypto is never imported, so these are not crypto calls."""
        src = (
            "const fake = { createHash: (a) => ({ update: () => ({ digest: () => a }) }) };\n"
            "const d = fake.createHash('sha256').update('x').digest();\n"
        )
        assert scan_source(scanner, ctx, "a.js", src) == []

    def test_commented_out_call_is_not_detected(self, scanner, ctx) -> None:
        src = (
            "import hashlib\n"
            "# h = hashlib.md5(data).hexdigest()\n"
            "'''\nh = hashlib.sha1(data)\n'''\n"
        )
        assert scan_source(scanner, ctx, "a.py", src) == []


# =============================================================================
# Corpus-level measurement and scanner plumbing
# =============================================================================
CORPUS = Path(__file__).resolve().parents[2] / "examples" / "repositories"


@pytest.mark.skipif(not CORPUS.is_dir(), reason="corpus not present")
class TestCorpus:
    def test_zero_findings_in_false_positive_files(self, scanner) -> None:
        """The measurement that makes any precision figure meaningful."""
        ctx = ScanContext(scan_id=uuid4(), root_path=CORPUS)
        outcome = scanner.scan(ctx)
        offenders = [
            e for e in outcome.evidence if "false_positive" in (e.file_path or "")
        ]
        assert offenders == [], (
            f"{len(offenders)} false positive(s): "
            f"{[(e.locator, e.algorithm) for e in offenders[:5]]}"
        )

    def test_all_four_languages_produce_evidence(self, scanner) -> None:
        ctx = ScanContext(scan_id=uuid4(), root_path=CORPUS)
        outcome = scanner.scan(ctx)
        languages = {e.language for e in outcome.evidence}
        assert {"python", "java", "javascript", "typescript"} <= languages

    def test_tsx_contributes_evidence(self, scanner) -> None:
        ctx = ScanContext(scan_id=uuid4(), root_path=CORPUS)
        outcome = scanner.scan(ctx)
        tsx = [
            e for e in outcome.evidence
            if e.extra.get("grammar") == "TsxAnalyzer"
        ]
        assert tsx, "no evidence came from the TSX grammar"

    def test_no_evidence_lacks_provenance(self, scanner) -> None:
        ctx = ScanContext(scan_id=uuid4(), root_path=CORPUS)
        outcome = scanner.scan(ctx)
        for e in outcome.evidence:
            assert e.rule_id
            assert e.locator
            assert e.line is not None
            assert e.detection_method is DetectionMethod.AST
            assert 0.0 < e.confidence <= 1.0

    def test_scan_reports_coverage(self, scanner) -> None:
        ctx = ScanContext(scan_id=uuid4(), root_path=CORPUS)
        outcome = scanner.scan(ctx)
        assert outcome.files_examined > 0
        run = outcome.to_run("source_code", 10)
        assert run.evidence_count == len(outcome.evidence)


class TestScannerPlumbing:
    def test_unsupported_language_is_reported_not_ignored(
        self, scanner, tmp_path: Path
    ) -> None:
        """A silently skipped language would read as 'clean'."""
        ctx = ScanContext(
            scan_id=uuid4(), root_path=tmp_path, languages=("python", "cobol")
        )
        outcome = scanner.scan(ctx)
        assert any("cobol" in e for e in outcome.errors)

    def test_language_filter_is_honoured(self, scanner, tmp_path: Path) -> None:
        (tmp_path / "a.py").write_text("import hashlib\nhashlib.md5(b'')\n")
        (tmp_path / "b.js").write_text(
            "const c = require('crypto');\nc.createHash('md5');\n"
        )
        ctx = ScanContext(scan_id=uuid4(), root_path=tmp_path, languages=("python",))
        outcome = scanner.scan(ctx)
        assert {e.language for e in outcome.evidence} == {"python"}

    def test_oversized_file_is_skipped_and_counted(
        self, scanner, tmp_path: Path
    ) -> None:
        from app.scanner.base import ScanLimits

        (tmp_path / "big.py").write_text("import hashlib\n" + "x = 1\n" * 5000)
        ctx = ScanContext(
            scan_id=uuid4(),
            root_path=tmp_path,
            limits=ScanLimits(max_file_bytes=100),
        )
        outcome = scanner.scan(ctx)
        assert outcome.skip_reasons.get("file_too_large") == 1

    def test_binary_content_is_skipped(self, scanner, tmp_path: Path) -> None:
        """A .ts MPEG transport stream must not reach a parser."""
        (tmp_path / "stream.ts").write_bytes(b"\x47\x40\x00\x10\x00" + b"\x00" * 200)
        ctx = ScanContext(scan_id=uuid4(), root_path=tmp_path)
        outcome = scanner.scan(ctx)
        assert outcome.skip_reasons.get("binary_content") == 1
        assert outcome.evidence == []

    def test_excluded_directories_are_not_walked(
        self, scanner, tmp_path: Path
    ) -> None:
        vendored = tmp_path / "node_modules" / "pkg"
        vendored.mkdir(parents=True)
        (vendored / "a.js").write_text(
            "const c = require('crypto');\nc.createHash('md5');\n"
        )
        ctx = ScanContext(scan_id=uuid4(), root_path=tmp_path)
        outcome = scanner.scan(ctx)
        assert outcome.evidence == []

    def test_malformed_source_does_not_raise(self, scanner, ctx) -> None:
        """Untrusted input: malformed files are expected, not exceptional."""
        assert scan_source(scanner, ctx, "a.py", "def (((( broken") == []

    def test_empty_file(self, scanner, ctx) -> None:
        assert scan_source(scanner, ctx, "a.py", "") == []

    def test_unknown_extension_returns_nothing(self, scanner, ctx) -> None:
        assert scan_source(scanner, ctx, "a.rb", "require 'digest'") == []


class TestLanguageDetection:
    @pytest.mark.parametrize(
        ("filename", "language"),
        [
            ("a.py", "python"), ("a.pyi", "python"),
            ("A.java", "java"),
            ("a.js", "javascript"), ("a.mjs", "javascript"),
            ("a.cjs", "javascript"), ("a.jsx", "javascript"),
            ("a.ts", "typescript"), ("a.tsx", "typescript"),
            ("a.mts", "typescript"), ("a.cts", "typescript"),
            ("a.rb", None), ("a.go", None), ("a.txt", None),
            ("types.d.ts", None),
        ],
    )
    def test_detection(self, filename: str, language: str | None) -> None:
        assert detect_language(filename) == language

    def test_binary_detection(self) -> None:
        assert looks_like_text(b"const x = 1;\n")
        assert not looks_like_text(b"\x00\x01\x02binary")


class TestNoIntelligenceInScanner:
    """Invariant 7 held through Stage 2."""

    def test_scanner_code_has_no_classification_literals(self) -> None:
        """No scanner module may name a quantum classification or risk level *in code*.

        Checked over the parsed AST rather than the raw text: docstrings legitimately
        discuss classifications when explaining why a rule exists, and a text search
        cannot tell an explanation from an assignment. What must not exist is an
        actual string literal, identifier or import carrying a classification --
        that would mean intelligence had leaked out of the knowledge base.
        """
        import ast

        scanner_dir = Path(__file__).resolve().parents[1] / "app" / "scanner"
        banned = {
            "QUANTUM_VULNERABLE",
            "QUANTUM_IMPACT",
            "QUANTUM_RESILIENT",
            "PQC_NATIVE",
            "RiskLevel",
            "QuantumClassification",
        }
        offences: list[str] = []

        for path in sorted(scanner_dir.rglob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))

            # Identify docstrings by *position* -- the first statement of a module,
            # class or function body. Comparing values does not work, because
            # ast.get_docstring() returns a dedented string that no longer equals the
            # raw constant it came from.
            docstring_nodes: set[int] = set()
            for n in ast.walk(tree):
                if not isinstance(
                    n, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef
                ):
                    continue
                body = getattr(n, "body", None)
                if not body:
                    continue
                first = body[0]
                if (
                    isinstance(first, ast.Expr)
                    and isinstance(first.value, ast.Constant)
                    and isinstance(first.value.value, str)
                ):
                    docstring_nodes.add(id(first.value))

            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    if id(node) in docstring_nodes:
                        continue
                    for token in banned:
                        if token in node.value:
                            offences.append(f"{path.name}: string literal {token!r}")
                elif isinstance(node, ast.Name) and node.id in banned:
                    offences.append(f"{path.name}: identifier {node.id}")
                elif isinstance(node, ast.Attribute) and node.attr in banned:
                    offences.append(f"{path.name}: attribute {node.attr}")
                elif isinstance(node, ast.Import | ast.ImportFrom):
                    for alias in node.names:
                        if alias.name in banned:
                            offences.append(f"{path.name}: import {alias.name}")

        assert offences == [], (
            "cryptographic intelligence found in scanner code: " + "; ".join(offences)
        )

    def test_evidence_from_scanner_has_no_interpretation(self, scanner, ctx) -> None:
        src = "import hashlib\nhashlib.md5(b'x')\n"
        ev = scan_source(scanner, ctx, "a.py", src)
        assert len(ev) == 1
        dumped = ev[0].model_dump()
        for field in ("risk_score", "risk_level", "quantum_classification"):
            assert field not in dumped
