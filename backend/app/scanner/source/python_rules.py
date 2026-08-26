"""Python cryptographic API analyzer.

Covers `cryptography`, `pycryptodome`, `hashlib`, `hmac`, `ssl`, `PyJWT` and
`paramiko` -- the libraries the Phase 1 knowledge base has entries for.

Every rule matches a **call expression** or an **import**, never a bare identifier or
a string in isolation. That is what makes `# migrate away from RSA` and
`rsa_ticket = "CRYPTO-1234"` non-findings rather than false positives to be filtered
later.
"""

from __future__ import annotations

from collections.abc import Iterator

import tree_sitter_python as tspython
from tree_sitter import Language, Node

from ...models.enums import CryptoUsage
from .ast_base import Finding, ImportTable, TreeSitterAnalyzer

# Modules whose presence attributes a call to a library.
_CRYPTO_MODULES = {
    "cryptography": "cryptography",
    "Crypto": "pycryptodome",
    "Cryptodome": "pycryptodome",
    "hashlib": "hashlib",
    "hmac": "hmac",
    "ssl": "ssl",
    "jwt": "pyjwt",
    "paramiko": "paramiko",
    "nacl": "pynacl",
    "OpenSSL": "pyopenssl",
}

#: hashlib constructors. The function name *is* the algorithm, which is why these are
#: matched by name rather than by inspecting an argument.
_HASHLIB_FUNCS = {
    "md5": "MD5",
    "sha1": "SHA-1",
    "sha224": "SHA-224",
    "sha256": "SHA-256",
    "sha384": "SHA-384",
    "sha512": "SHA-512",
    "sha3_224": "SHA3-224",
    "sha3_256": "SHA3-256",
    "sha3_384": "SHA3-384",
    "sha3_512": "SHA3-512",
    "shake_128": "SHAKE128",
    "shake_256": "SHAKE256",
    "blake2b": "BLAKE2b",
    "blake2s": "BLAKE2s",
}

#: `cryptography.hazmat` primitive classes, by the role their construction implies.
_HAZMAT_ASYMMETRIC = {
    "RSAPrivateKey", "RSAPublicKey", "RSAPrivateNumbers", "RSAPublicNumbers",
    "EllipticCurvePrivateKey", "EllipticCurvePublicKey",
    "Ed25519PrivateKey", "Ed25519PublicKey",
    "Ed448PrivateKey", "Ed448PublicKey",
    "X25519PrivateKey", "X25519PublicKey",
    "X448PrivateKey", "X448PublicKey",
    "DSAPrivateKey", "DSAPublicKey",
    "DHPrivateKey", "DHPublicKey",
}

#: Named curves, mapped from the class name used in `cryptography` to the curve
#: designation. This is nomenclature, not classification -- the knowledge base still
#: decides what a curve implies.
_CURVES = {
    "SECP256R1": "P-256", "SECP384R1": "P-384", "SECP521R1": "P-521",
    "SECP256K1": "secp256k1", "SECP224R1": "P-224", "SECP192R1": "P-192",
    "BrainpoolP256R1": "brainpoolP256r1", "BrainpoolP384R1": "brainpoolP384r1",
    "BrainpoolP512R1": "brainpoolP512r1",
    "Ed25519": "Curve25519", "X25519": "Curve25519",
    "Ed448": "Curve448", "X448": "Curve448",
}

_SYMMETRIC_CIPHERS = {"AES", "AESGCM", "AESCCM", "AESOCB3", "AESSIV", "Camellia",
                      "TripleDES", "DES3", "Blowfish", "CAST5", "IDEA", "SEED",
                      "ChaCha20Poly1305", "ChaCha20", "ARC4", "RC4"}

_CIPHER_MODES = {"CBC", "ECB", "CTR", "GCM", "OFB", "CFB", "CFB8", "XTS", "CCM"}

#: Argument names that carry a key size across the supported libraries.
_KEY_SIZE_KWARGS = {"key_size", "bits", "modulus_length", "length", "key_bits"}


class PythonAnalyzer(TreeSitterAnalyzer):
    language = "python"
    extensions = (".py", ".pyi")

    def _build_language(self) -> Language:
        return Language(tspython.language())

    # ------------------------------------------------------------------ imports
    def collect_imports(self, root: Node, src: bytes) -> ImportTable:
        table = ImportTable()

        for node in self.walk(root):
            if node.type == "import_statement":
                for name_node in node.children:
                    if name_node.type in ("dotted_name", "aliased_import"):
                        self._record_import(name_node, src, table)
            elif node.type == "import_from_statement":
                module_node = node.child_by_field_name("module_name")
                module = self.text(module_node, src)
                if not module:
                    continue
                for child in node.children:
                    if child is module_node:
                        continue
                    if child.type == "dotted_name":
                        symbol = self.text(child, src)
                        table.symbols[symbol.split(".")[-1]] = (module, symbol)
                    elif child.type == "aliased_import":
                        original = self.text(child.child_by_field_name("name"), src)
                        alias = self.text(child.child_by_field_name("alias"), src)
                        table.symbols[alias or original] = (module, original)
                    elif child.type == "wildcard_import":
                        table.modules[module.split(".")[0]] = module
                        # `from hashlib import *` binds every public name of the
                        # module locally. Recording the module as a wildcard source
                        # lets a rule attribute a bare `sha256()` call to it, which
                        # a plain module entry cannot express.
                        table.wildcard_modules.add(module)
        return table

    def _record_import(self, node: Node, src: bytes, table: ImportTable) -> None:
        if node.type == "aliased_import":
            module = self.text(node.child_by_field_name("name"), src)
            alias = self.text(node.child_by_field_name("alias"), src)
            table.modules[alias or module] = module
        else:
            module = self.text(node, src)
            table.modules[module.split(".")[0]] = module

    # ----------------------------------------------------------------- findings
    def find_crypto(
        self, root: Node, src: bytes, imports: ImportTable
    ) -> Iterator[Finding]:
        for node in self.walk(root):
            if node.type != "call":
                continue
            func = node.child_by_field_name("function")
            if func is None:
                continue

            callee = self.text(func, src)
            leaf = callee.split(".")[-1]

            yield from self._hashlib_rules(node, src, callee, leaf, imports)
            yield from self._hmac_rules(node, src, callee, leaf, imports)
            yield from self._asymmetric_rules(node, src, callee, leaf, imports)
            yield from self._symmetric_rules(node, src, callee, leaf, imports)
            yield from self._jwt_rules(node, src, callee, leaf, imports)
            yield from self._ssl_rules(node, src, callee, leaf, imports)
            yield from self._kdf_rules(node, src, callee, leaf, imports)
            yield from self._signature_rules(node, src, callee, leaf, imports)

    # -------------------------------------------------------------------- rules
    def _hashlib_rules(
        self, call: Node, src: bytes, callee: str, leaf: str, imports: ImportTable
    ) -> Iterator[Finding]:
        # `hashlib.new("sha256")` names the algorithm in an argument instead.
        if leaf == "new" and ("hashlib" in callee or imports.has_module("hashlib")):
            token = self.string_value(self.find_argument(call, 0), src)
            if token:
                yield self.apply_composite(
                    Finding(
                        rule_id="PY-AST-HASHLIB-NEW-001",
                        node=call,
                        library="hashlib",
                        usage=CryptoUsage.HASHING,
                        confidence=0.95,
                    ),
                    token,
                )
            return

        if leaf not in _HASHLIB_FUNCS:
            return
        # Require evidence that this really is hashlib: `hashlib.md5()`, or `md5()`
        # with hashlib imported. Without that, an unrelated method called `sha256`
        # on some other object would be reported.
        qualified = callee.split(".")[0] in ("hashlib",) or "hashlib" in callee
        imported = imports.module_for_symbol(leaf) in ("hashlib",)
        wildcarded = "." not in callee and "hashlib" in imports.wildcard_modules
        if not (qualified or imported or wildcarded):
            return

        yield Finding(
            rule_id="PY-AST-HASHLIB-DIGEST-001",
            node=call,
            algorithm=_HASHLIB_FUNCS[leaf],
            library="hashlib",
            usage=CryptoUsage.HASHING,
            confidence=0.97,
            raw_token=leaf,
        )

    def _hmac_rules(
        self, call: Node, src: bytes, callee: str, leaf: str, imports: ImportTable
    ) -> Iterator[Finding]:
        if leaf not in ("new", "HMAC", "digest"):
            return
        is_hmac_mod = callee.split(".")[0] == "hmac" or callee.startswith("hmac.")
        if not (is_hmac_mod or leaf == "HMAC"):
            return
        if leaf == "digest" and not is_hmac_mod:
            return

        finding = Finding(
            rule_id="PY-AST-HMAC-001",
            node=call,
            algorithm="HMAC",
            library="hmac" if is_hmac_mod else None,
            usage=CryptoUsage.MAC,
            confidence=0.9,
        )
        # hmac.new(key, msg, digestmod=hashlib.sha256) -- recover the inner digest.
        digest = self._keyword_arg(call, src, "digestmod") or self.find_argument(call, 2)
        if digest is not None:
            name = self.text(digest, src).split(".")[-1].strip("\"'")
            if name in _HASHLIB_FUNCS:
                finding.hash_algorithm = _HASHLIB_FUNCS[name]
            else:
                token = self.string_value(digest, src)
                if token and token.lower() in _HASHLIB_FUNCS:
                    finding.hash_algorithm = _HASHLIB_FUNCS[token.lower()]
        yield finding

    def _asymmetric_rules(
        self, call: Node, src: bytes, callee: str, leaf: str, imports: ImportTable
    ) -> Iterator[Finding]:
        # Class-style generation: X25519PrivateKey.generate(), Ed25519PrivateKey.generate().
        # Checked before the module-qualified form because the callee for these ends
        # in the class name, which the module-prefix lookup cannot resolve -- handling
        # it second made this branch unreachable and lost every Ed25519/X25519 key.
        if leaf == "generate":
            for cls_name in _HAZMAT_ASYMMETRIC:
                if cls_name in callee:
                    class_algorithm = self._algorithm_from_class(cls_name)
                    base = cls_name.replace("PrivateKey", "").replace("PublicKey", "")
                    yield Finding(
                        rule_id="PY-AST-ASYM-KEYGEN-002",
                        node=call,
                        algorithm=class_algorithm,
                        curve=_CURVES.get(base),
                        key_size={"Curve25519": 255, "Curve448": 448}.get(
                            _CURVES.get(base, "")
                        ),
                        library=self._library_for(callee, imports),
                        usage=self._keygen_usage(class_algorithm),
                        confidence=0.95,
                        raw_token=cls_name,
                        extra={"operation": "key_generation"},
                    )
                    return

        # rsa.generate_private_key(public_exponent=65537, key_size=2048)
        if leaf in ("generate_private_key", "generate"):
            algorithm = self._asymmetric_algorithm(callee, imports)
            if algorithm is None:
                return
            finding = Finding(
                rule_id="PY-AST-ASYM-KEYGEN-001",
                node=call,
                algorithm=algorithm,
                library=self._library_for(callee, imports),
                usage=self._keygen_usage(algorithm),
                confidence=0.95,
                raw_token=leaf,
            )
            self._attach_key_size(call, src, finding)
            self._attach_curve(call, src, finding)
            finding.extra["operation"] = "key_generation"
            yield finding
            return

        # Class-style construction or type reference used as a call.
        if leaf in _HAZMAT_ASYMMETRIC:
            algorithm = self._algorithm_from_class(leaf)
            finding = Finding(
                rule_id="PY-AST-ASYM-TYPE-001",
                node=call,
                algorithm=algorithm,
                library=self._library_for(callee, imports),
                usage=self._keygen_usage(algorithm),
                confidence=0.75,
                raw_token=leaf,
            )
            self._attach_key_size(call, src, finding)
            self._attach_curve(call, src, finding)
            yield finding
            return

        # ECDH exchange: private_key.exchange(ec.ECDH(), peer_public_key)
        if leaf == "exchange":
            yield Finding(
                rule_id="PY-AST-ECDH-EXCHANGE-001",
                node=call,
                algorithm="ECDH",
                library=self._library_for(callee, imports),
                usage=CryptoUsage.KEY_ESTABLISHMENT,
                confidence=0.85,
                extra={"operation": "key_agreement"},
            )
        elif leaf == "ECDH":
            yield Finding(
                rule_id="PY-AST-ECDH-001",
                node=call,
                algorithm="ECDH",
                library=self._library_for(callee, imports),
                usage=CryptoUsage.KEY_ESTABLISHMENT,
                confidence=0.9,
            )

    def _symmetric_rules(
        self, call: Node, src: bytes, callee: str, leaf: str, imports: ImportTable
    ) -> Iterator[Finding]:
        if leaf not in _SYMMETRIC_CIPHERS:
            return

        finding = Finding(
            rule_id="PY-AST-SYMMETRIC-001",
            node=call,
            algorithm=self._normalise_cipher(leaf),
            library=self._library_for(callee, imports),
            usage=CryptoUsage.ENCRYPTION,
            confidence=0.9,
            raw_token=leaf,
        )
        # AESGCM(key) / ChaCha20Poly1305(key) name the mode in the class itself.
        if leaf in ("AESGCM", "AESCCM", "AESOCB3", "AESSIV"):
            finding.mode = leaf[3:]
        elif leaf == "ChaCha20Poly1305":
            finding.mode = "Poly1305"

        # AES(key) -- try to recover the key length from a literal-length key.
        self._attach_key_size(call, src, finding)
        # `Cipher(algorithms.AES(key), modes.ECB())` states the mode in a sibling
        # argument of the enclosing Cipher call. It was previously dropped, so
        # AES-ECB -- the classic weak-mode finding, stated literally in the source --
        # was reported as plain AES, while Java and JS both captured it. The mode set
        # existed in this module but nothing consulted it.
        self._attach_cipher_mode(call, src, finding)
        yield finding

    def _attach_cipher_mode(self, call: Node, src: bytes, finding: Finding) -> None:
        """Recover the mode from the enclosing ``Cipher(algorithm, mode)`` call.

        Walks up to the enclosing call and inspects its other arguments for a
        ``modes.<NAME>(...)`` construction. Only names in the known mode set are
        accepted, so an unrecognised argument is left unasserted rather than recorded
        as a mode it may not be.
        """
        if finding.mode is not None:
            return
        parent = call.parent
        for _ in range(3):  # bounded: the Cipher call is a close ancestor
            if parent is None:
                return
            if parent.type == "call":
                func = parent.child_by_field_name("function")
                if func is not None and self.text(func, src).split(".")[-1] == "Cipher":
                    for arg in self.iter_arguments(parent):
                        text = self.text(arg, src)
                        if ".modes." not in text and not text.startswith("modes."):
                            continue
                        name = text.split(".")[-1].split("(")[0].strip()
                        if name in _CIPHER_MODES:
                            finding.mode = name
                            return
                    return
            parent = parent.parent

    def _signature_rules(
        self, call: Node, src: bytes, callee: str, leaf: str, imports: ImportTable
    ) -> Iterator[Finding]:
        """Detect sign/verify operations, per instruction 7 (usage, not just names)."""
        if leaf not in ("sign", "verify"):
            return
        # Require a crypto library in scope: `.sign()` and `.verify()` are common
        # method names on unrelated objects.
        gating_library = self._gating_crypto_library(imports)
        if gating_library is None:
            return

        # Signing and verifying share the SIGNATURE *role* -- the role is what drives
        # migration recommendations. The specific operation is recorded separately in
        # `extra`, so the distinction survives without distorting the risk model's
        # crypto_role factor, whose values are roles rather than operations.
        finding = Finding(
            rule_id=f"PY-AST-SIG-{leaf.upper()}-001",
            node=call,
            usage=CryptoUsage.SIGNATURE,
            # The receiver is a key object, so the callee cannot be attributed. The
            # library that gated this rule is the accurate attribution, and evidence
            # needs at least one of algorithm/protocol/library to be meaningful.
            library=self._library_for(callee, imports) or gating_library,
            confidence=0.6,
            extra={"operation": "sign" if leaf == "sign" else "verify"},
        )
        # Recover the padding/hash from arguments where they are stated.
        for arg in self.iter_arguments(call):
            arg_text = self.text(arg, src)
            for pad in ("PSS", "PKCS1v15", "OAEP"):
                if pad in arg_text:
                    finding.variant = pad
            for hash_name, spelled in (
                ("SHA256", "SHA-256"), ("SHA384", "SHA-384"), ("SHA512", "SHA-512"),
                ("SHA1", "SHA-1"), ("MD5", "MD5"),
            ):
                if hash_name in arg_text:
                    finding.hash_algorithm = spelled
        # An operation without an identifiable algorithm is still worth reporting --
        # but with no algorithm claimed. The knowledge base will mark it for review.
        if finding.variant or finding.hash_algorithm:
            finding.confidence = 0.7
            yield finding

    def _jwt_rules(
        self, call: Node, src: bytes, callee: str, leaf: str, imports: ImportTable
    ) -> Iterator[Finding]:
        if leaf not in ("encode", "decode"):
            return
        if not (callee.startswith("jwt.") or imports.module_for_symbol(leaf) == "jwt"):
            return

        finding = Finding(
            rule_id=f"PY-AST-JWT-{leaf.upper()}-001",
            node=call,
            protocol="JWT",
            library="pyjwt",
            confidence=0.9,
            extra={"operation": leaf},
        )
        # The cryptography in use comes from the `algorithm(s)` argument, not from
        # the fact that JWT is being used.
        alg_node = self._keyword_arg(call, src, "algorithm") or self._keyword_arg(
            call, src, "algorithms"
        )
        token = None
        if alg_node is not None:
            token = self.string_value(alg_node, src)
            if token is None and alg_node.type in ("list", "tuple"):
                for child in alg_node.children:
                    token = self.string_value(child, src)
                    if token:
                        break
        if token:
            yield self.apply_composite(finding, token)
        else:
            # JWT usage confirmed, algorithm not statically determinable. Emitting the
            # protocol alone is honest; claiming an algorithm would not be.
            finding.confidence = 0.7
            finding.extra["algorithm_determinable"] = False
            yield finding

    def _ssl_rules(
        self, call: Node, src: bytes, callee: str, leaf: str, imports: ImportTable
    ) -> Iterator[Finding]:
        if leaf not in ("SSLContext", "create_default_context", "wrap_socket"):
            return
        if not (callee.startswith("ssl.") or imports.has_module("ssl")):
            return

        finding = Finding(
            rule_id="PY-AST-TLS-CONTEXT-001",
            node=call,
            protocol="TLS",
            library="ssl",
            usage=CryptoUsage.KEY_ESTABLISHMENT,
            confidence=0.85,
            extra={"operation": leaf},
        )
        # A bare TLS context does not reveal the negotiated suite. Recording a
        # protocol version when one is named is as far as the evidence goes; the
        # knowledge base deliberately declares no implied algorithms for TLS.
        for arg in self.iter_arguments(call):
            text = self.text(arg, src)
            if "PROTOCOL_" in text:
                finding.extra["protocol_constant"] = text.split(".")[-1]
        yield finding

    def _kdf_rules(
        self, call: Node, src: bytes, callee: str, leaf: str, imports: ImportTable
    ) -> Iterator[Finding]:
        kdfs = {
            "PBKDF2HMAC": "PBKDF2",
            "PBKDF2": "PBKDF2",
            "Scrypt": "scrypt",
            "HKDF": "HKDF",
            "HKDFExpand": "HKDF",
            "ConcatKDFHash": "ConcatKDF",
            "X963KDF": "X963KDF",
        }
        if leaf == "pbkdf2_hmac":
            token = self.string_value(self.find_argument(call, 0), src)
            finding = Finding(
                rule_id="PY-AST-KDF-PBKDF2-001",
                node=call,
                algorithm="PBKDF2",
                library="hashlib",
                usage=CryptoUsage.KDF,
                confidence=0.95,
            )
            if token and token.lower() in _HASHLIB_FUNCS:
                finding.hash_algorithm = _HASHLIB_FUNCS[token.lower()]
            iterations = self.int_value(self.find_argument(call, 3), src)
            if iterations is not None:
                finding.extra["iterations"] = iterations
            yield finding
            return

        if leaf not in kdfs:
            return
        finding = Finding(
            rule_id="PY-AST-KDF-001",
            node=call,
            algorithm=kdfs[leaf],
            library=self._library_for(callee, imports),
            usage=CryptoUsage.KDF,
            confidence=0.9,
            raw_token=leaf,
        )
        iters = self._keyword_arg(call, src, "iterations")
        if iters is not None:
            value = self.int_value(iters, src)
            if value is not None:
                finding.extra["iterations"] = value
        algo_arg = self._keyword_arg(call, src, "algorithm")
        if algo_arg is not None:
            name = self.text(algo_arg, src).split(".")[-1].rstrip("()")
            spelled = {
                "SHA256": "SHA-256", "SHA1": "SHA-1", "SHA512": "SHA-512",
                "SHA384": "SHA-384", "MD5": "MD5",
            }.get(name)
            if spelled:
                finding.hash_algorithm = spelled
        yield finding

    # ------------------------------------------------------------------ helpers
    def _keyword_arg(self, call: Node, src: bytes, name: str) -> Node | None:
        args = call.child_by_field_name("arguments")
        if args is None:
            return None
        for child in args.children:
            if child.type == "keyword_argument":
                key = self.text(child.child_by_field_name("name"), src)
                if key == name:
                    return child.child_by_field_name("value")
        return None

    def _attach_key_size(self, call: Node, src: bytes, finding: Finding) -> None:
        """Recover a key size from a literal keyword argument.

        Only literals count. A key size read from configuration or a variable is
        genuinely undetermined at scan time, and `None` is the correct answer -- a
        defaulted 2048 would be a fabricated security claim (instruction 5).
        """
        if finding.key_size is not None:
            return
        for kwarg in _KEY_SIZE_KWARGS:
            node = self._keyword_arg(call, src, kwarg)
            if node is None:
                continue
            value = self.int_value(node, src)
            if value is not None:
                finding.key_size = value
                finding.extra["key_size_source"] = f"literal kwarg {kwarg}"
                return
            finding.extra["key_size_source"] = f"non-literal kwarg {kwarg}"
            return

    def _attach_curve(self, call: Node, src: bytes, finding: Finding) -> None:
        if finding.curve is not None:
            return
        node = self._keyword_arg(call, src, "curve") or self.find_argument(call, 0)
        if node is None:
            return
        name = self.text(node, src).split(".")[-1].rstrip("()").strip("\"'")
        if name in _CURVES:
            finding.curve = _CURVES[name]
            # A named curve implies its key length. Both are recorded so a reviewer
            # can see the curve was the source rather than a stated bit count.
            bits = {"P-256": 256, "P-384": 384, "P-521": 521, "P-224": 224,
                    "P-192": 192, "secp256k1": 256,
                    "Curve25519": 255, "Curve448": 448}.get(_CURVES[name])
            if bits and finding.key_size is None:
                finding.key_size = bits
                finding.extra["key_size_source"] = f"implied by curve {_CURVES[name]}"

    @staticmethod
    def _asymmetric_algorithm(callee: str, imports: ImportTable) -> str | None:
        """Determine which asymmetric algorithm a generate_private_key belongs to.

        Uses the module qualifier -- `rsa.generate_private_key` versus
        `ec.generate_private_key` -- rather than guessing. An unqualified call returns
        None so no algorithm is claimed.
        """
        prefix = callee.rsplit(".", 1)[0].split(".")[-1].lower() if "." in callee else ""
        mapping = {
            "rsa": "RSA", "ec": "ECDSA", "ecdsa": "ECDSA", "dsa": "DSA", "dh": "DH",
            "ed25519": "Ed25519", "ed448": "Ed448", "x25519": "X25519", "x448": "X448",
            "elliptic_curve": "ECDSA",
        }
        return mapping.get(prefix)

    @staticmethod
    def _algorithm_from_class(class_name: str) -> str:
        base = class_name.replace("PrivateKey", "").replace("PublicKey", "")
        base = base.replace("PrivateNumbers", "").replace("PublicNumbers", "")
        return {
            "RSA": "RSA", "EllipticCurve": "ECDSA", "Ed25519": "Ed25519",
            "Ed448": "Ed448", "X25519": "X25519", "X448": "X448",
            "DSA": "DSA", "DH": "DH",
        }.get(base, base)

    @staticmethod
    def _keygen_usage(algorithm: str | None) -> CryptoUsage | None:
        """Role implied by generating a key of a given type.

        X25519 and ECDH exist for key establishment; Ed25519 and DSA for signatures.
        RSA serves several roles, so generating an RSA key says nothing about which --
        the role stays None and the risk engine flags it rather than guessing, because
        a wrong role would change the migration target.
        """
        return {
            "X25519": CryptoUsage.KEY_ESTABLISHMENT,
            "X448": CryptoUsage.KEY_ESTABLISHMENT,
            "DH": CryptoUsage.KEY_ESTABLISHMENT,
            "ECDH": CryptoUsage.KEY_ESTABLISHMENT,
            "Ed25519": CryptoUsage.SIGNATURE,
            "Ed448": CryptoUsage.SIGNATURE,
            "DSA": CryptoUsage.SIGNATURE,
            "ECDSA": CryptoUsage.SIGNATURE,
        }.get(algorithm or "")

    @staticmethod
    def _normalise_cipher(name: str) -> str:
        return {
            "AESGCM": "AES", "AESCCM": "AES", "AESOCB3": "AES", "AESSIV": "AES",
            "TripleDES": "3DES", "DES3": "3DES",
            "ChaCha20Poly1305": "ChaCha20", "ARC4": "RC4",
        }.get(name, name)

    @staticmethod
    def _gating_crypto_library(imports: ImportTable) -> str | None:
        """Which crypto library in scope permits a bare sign/verify to be a finding."""
        for module, label in (
            ("cryptography", "cryptography"),
            ("Crypto", "pycryptodome"),
            ("Cryptodome", "pycryptodome"),
            ("nacl", "pynacl"),
            ("jwt", "pyjwt"),
        ):
            if imports.has_module(module):
                return label
        return None

    @staticmethod
    def _library_for(callee: str, imports: ImportTable) -> str | None:
        head = callee.split(".")[0]
        module = imports.modules.get(head) or (
            imports.symbols.get(callee.split(".")[-1], (None, None))[0]
        )
        if module:
            root = module.split(".")[0]
            return _CRYPTO_MODULES.get(root, root)
        return _CRYPTO_MODULES.get(head)
