"""JavaScript and TypeScript cryptographic API analyzer.

One rule set, three grammars. JavaScript, TypeScript and TSX share their expression
syntax, so the crypto-detection logic is identical -- but the *grammars* are not
interchangeable. Handing a `.ts` file to the JavaScript grammar produces a tree full
of ERROR nodes (verified: 22 errors on a representative sample, 8 on `.tsx`), which
would silently lose findings. So the analyzer is parameterised by grammar and
subclassed per language, rather than assuming TypeScript works because JavaScript does.

Covers `node:crypto`, WebCrypto (`crypto.subtle`), `jsonwebtoken`, `jose` and
`crypto-js`.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator

import tree_sitter_javascript as tsjs
import tree_sitter_typescript as tsts
from tree_sitter import Language, Node

from ...models.enums import CryptoUsage
from .ast_base import Finding, ImportTable, TreeSitterAnalyzer

_CRYPTO_MODULES = {
    "crypto": "node:crypto",
    "node:crypto": "node:crypto",
    "jsonwebtoken": "jsonwebtoken",
    "jose": "jose",
    "node-jose": "jose",
    "crypto-js": "crypto-js",
    "bcrypt": "bcrypt",
    "bcryptjs": "bcrypt",
    "tweetnacl": "tweetnacl",
    "elliptic": "elliptic",
    "node-forge": "node-forge",
}

#: node:crypto factory functions and the role each implies.
_NODE_FACTORIES: dict[str, tuple[CryptoUsage, str]] = {
    "createHash": (CryptoUsage.HASHING, "JS-AST-CREATEHASH-001"),
    "createHmac": (CryptoUsage.MAC, "JS-AST-CREATEHMAC-001"),
    "createCipheriv": (CryptoUsage.ENCRYPTION, "JS-AST-CIPHER-001"),
    "createDecipheriv": (CryptoUsage.ENCRYPTION, "JS-AST-DECIPHER-001"),
    "createCipher": (CryptoUsage.ENCRYPTION, "JS-AST-CIPHER-LEGACY-001"),
    "createDecipher": (CryptoUsage.ENCRYPTION, "JS-AST-DECIPHER-LEGACY-001"),
    "createSign": (CryptoUsage.SIGNATURE, "JS-AST-SIGN-001"),
    "createVerify": (CryptoUsage.SIGNATURE, "JS-AST-VERIFY-001"),
    "createDiffieHellman": (CryptoUsage.KEY_ESTABLISHMENT, "JS-AST-DH-001"),
    "createECDH": (CryptoUsage.KEY_ESTABLISHMENT, "JS-AST-ECDH-001"),
}

_KEYGEN_FUNCS = {"generateKeyPair", "generateKeyPairSync", "generateKey",
                 "generateKeySync"}

_KDF_FUNCS = {"pbkdf2": "PBKDF2", "pbkdf2Sync": "PBKDF2", "scrypt": "scrypt",
              "scryptSync": "scrypt", "hkdf": "HKDF", "hkdfSync": "HKDF"}

#: crypto-js exposes algorithms as properties: CryptoJS.AES.encrypt(...)
_CRYPTOJS_ALGOS = {
    "AES": "AES", "DES": "DES", "TripleDES": "3DES", "RC4": "RC4",
    "Rabbit": "Rabbit", "RabbitLegacy": "Rabbit",
    "MD5": "MD5", "SHA1": "SHA-1", "SHA224": "SHA-224", "SHA256": "SHA-256",
    "SHA384": "SHA-384", "SHA512": "SHA-512", "SHA3": "SHA-3",
    "RIPEMD160": "RIPEMD160", "HmacMD5": "HMAC", "HmacSHA1": "HMAC",
    "HmacSHA256": "HMAC", "HmacSHA512": "HMAC", "PBKDF2": "PBKDF2",
}

#: WebCrypto algorithm names (SubtleCrypto), which appear in an options object.
_WEBCRYPTO_ALGOS = {
    "RSASSA-PKCS1-v1_5": ("RSA", CryptoUsage.SIGNATURE, "PKCS1-v1_5"),
    "RSA-PSS": ("RSA", CryptoUsage.SIGNATURE, "PSS"),
    "RSA-OAEP": ("RSA", CryptoUsage.KEY_ESTABLISHMENT, "OAEP"),
    "ECDSA": ("ECDSA", CryptoUsage.SIGNATURE, None),
    "ECDH": ("ECDH", CryptoUsage.KEY_ESTABLISHMENT, None),
    "Ed25519": ("Ed25519", CryptoUsage.SIGNATURE, None),
    "X25519": ("X25519", CryptoUsage.KEY_ESTABLISHMENT, None),
    "AES-GCM": ("AES", CryptoUsage.ENCRYPTION, "GCM"),
    "AES-CBC": ("AES", CryptoUsage.ENCRYPTION, "CBC"),
    "AES-CTR": ("AES", CryptoUsage.ENCRYPTION, "CTR"),
    "AES-KW": ("AES", CryptoUsage.KEY_ESTABLISHMENT, "KW"),
    "HMAC": ("HMAC", CryptoUsage.MAC, None),
    "PBKDF2": ("PBKDF2", CryptoUsage.KDF, None),
    "HKDF": ("HKDF", CryptoUsage.KDF, None),
}

_NAMED_CURVES = {
    "P-256": "P-256", "P-384": "P-384", "P-521": "P-521",
    "prime256v1": "P-256", "secp256r1": "P-256", "secp384r1": "P-384",
    "secp521r1": "P-521", "secp256k1": "secp256k1",
    "curve25519": "Curve25519", "x25519": "Curve25519", "ed25519": "Curve25519",
}

_CURVE_BITS = {"P-256": 256, "P-384": 384, "P-521": 521, "secp256k1": 256,
               "Curve25519": 255}


class _JsFamilyAnalyzer(TreeSitterAnalyzer):
    """Shared JS/TS detection logic. Subclasses supply the grammar."""

    _grammar: Callable[[], object] = staticmethod(tsjs.language)

    def _build_language(self) -> Language:
        return Language(self._grammar())

    # ------------------------------------------------------------------ imports
    def collect_imports(self, root: Node, src: bytes) -> ImportTable:
        table = ImportTable()

        for node in self.walk(root):
            if node.type == "import_statement":
                self._record_es_import(node, src, table)
            elif node.type in ("variable_declarator", "lexical_declaration"):
                self._record_require(node, src, table)
        return table

    def _record_es_import(self, node: Node, src: bytes, table: ImportTable) -> None:
        source_node = node.child_by_field_name("source")
        module = (self.string_value(source_node, src) or "").strip()
        if not module:
            return
        canonical = _CRYPTO_MODULES.get(module, module)

        for child in self.walk(node):
            if child.type == "import_clause":
                for sub in self.walk(child):
                    if sub.type == "identifier" and sub.parent is not None:
                        if sub.parent.type in ("import_clause", "namespace_import"):
                            table.modules[self.text(sub, src)] = canonical
                    elif sub.type == "import_specifier":
                        name = self.text(sub.child_by_field_name("name"), src)
                        alias_node = sub.child_by_field_name("alias")
                        alias = self.text(alias_node, src) if alias_node else name
                        if alias:
                            table.symbols[alias] = (canonical, name)
        table.modules.setdefault(canonical, canonical)

    def _record_require(self, node: Node, src: bytes, table: ImportTable) -> None:
        text = self.text(node, src)
        if "require(" not in text:
            return
        for call in self.walk(node):
            if call.type != "call_expression":
                continue
            fn = self.text(call.child_by_field_name("function"), src)
            if fn != "require":
                continue
            module = self.string_value(self.find_argument(call, 0), src)
            if not module:
                continue
            canonical = _CRYPTO_MODULES.get(module, module)
            declarator = node if node.type == "variable_declarator" else None
            if declarator is None:
                for child in self.walk(node):
                    if child.type == "variable_declarator":
                        declarator = child
                        break
            if declarator is not None:
                name_node = declarator.child_by_field_name("name")
                if name_node is not None and name_node.type == "identifier":
                    table.modules[self.text(name_node, src)] = canonical
                elif name_node is not None and name_node.type == "object_pattern":
                    # const { createHash } = require('crypto')
                    for sub in self.walk(name_node):
                        if sub.type in ("shorthand_property_identifier_pattern",
                                        "shorthand_property_identifier"):
                            sym = self.text(sub, src)
                            table.symbols[sym] = (canonical, sym)
                        elif sub.type == "pair_pattern":
                            key = self.text(sub.child_by_field_name("key"), src)
                            val = self.text(sub.child_by_field_name("value"), src)
                            if val:
                                table.symbols[val] = (canonical, key)
            table.modules.setdefault(canonical, canonical)

    # ----------------------------------------------------------------- findings
    def find_crypto(
        self, root: Node, src: bytes, imports: ImportTable
    ) -> Iterator[Finding]:
        for node in self.walk(root):
            if node.type != "call_expression":
                continue
            fn = node.child_by_field_name("function")
            if fn is None:
                continue
            callee = self.text(fn, src)
            local_leaf = callee.split(".")[-1].split("?.")[-1]
            # Match on the imported name, not the local alias, so
            # `import { createHash as digest }` is still recognised.
            leaf = (
                imports.original_name(local_leaf)
                if "." not in callee
                else local_leaf
            )

            yield from self._node_crypto_rules(node, src, callee, leaf, imports)
            yield from self._keygen_rules(node, src, callee, leaf, imports)
            yield from self._kdf_rules(node, src, callee, leaf, imports)
            yield from self._webcrypto_rules(node, src, callee, leaf, imports)
            yield from self._jwt_rules(node, src, callee, leaf, imports)
            yield from self._cryptojs_rules(node, src, callee, leaf, imports)

    # -------------------------------------------------------------------- rules
    def _node_crypto_rules(
        self, call: Node, src: bytes, callee: str, leaf: str, imports: ImportTable
    ) -> Iterator[Finding]:
        if leaf not in _NODE_FACTORIES:
            return
        # Require node:crypto in scope. `createHash` on an unrelated object is not a
        # crypto finding, and requiring the import removes that whole false-positive
        # class structurally.
        if not self._has_node_crypto(callee, leaf, imports):
            return

        usage, rule_id = _NODE_FACTORIES[leaf]
        finding = Finding(
            rule_id=rule_id,
            node=call,
            usage=usage,
            library="node:crypto",
            confidence=0.95,
            extra={"operation": leaf},
        )

        if leaf == "createECDH":
            curve = self.string_value(self.find_argument(call, 0), src)
            finding.algorithm = "ECDH"
            if curve:
                finding.raw_token = curve
                mapped = _NAMED_CURVES.get(curve, _NAMED_CURVES.get(curve.lower()))
                if mapped:
                    finding.curve = mapped
                    finding.key_size = _CURVE_BITS.get(mapped)
                    finding.extra["key_size_source"] = f"implied by curve {mapped}"
            yield finding
            return

        if leaf == "createDiffieHellman":
            finding.algorithm = "DH"
            size = self.int_value(self.find_argument(call, 0), src)
            if size is not None and size >= 512:
                finding.key_size = size
                finding.extra["key_size_source"] = "literal prime length argument"
            yield finding
            return

        token = self.string_value(self.find_argument(call, 0), src)
        if token is None:
            finding.confidence = 0.6
            finding.extra["algorithm_determinable"] = False
            yield finding
            return

        if leaf == "createHmac":
            # createHmac('sha256', key): the argument is the inner digest, and the
            # construction is HMAC.
            finding.algorithm = "HMAC"
            probe = self.apply_composite(Finding(rule_id=rule_id, node=call), token)
            finding.hash_algorithm = probe.hash_algorithm or probe.algorithm
            finding.raw_token = token
            yield finding
            return

        yield self.apply_composite(finding, token)

    def _keygen_rules(
        self, call: Node, src: bytes, callee: str, leaf: str, imports: ImportTable
    ) -> Iterator[Finding]:
        if leaf not in _KEYGEN_FUNCS:
            return
        # SubtleCrypto has its own generateKey with a different argument shape; the
        # WebCrypto rule handles it and reads the options object correctly.
        if "subtle" in callee:
            return
        if not self._has_node_crypto(callee, leaf, imports):
            return

        token = self.string_value(self.find_argument(call, 0), src)
        finding = Finding(
            rule_id="JS-AST-KEYGEN-001",
            node=call,
            library="node:crypto",
            confidence=0.95,
            extra={"operation": "key_generation"},
        )
        if token:
            finding.raw_token = token
            finding.algorithm = {
                "rsa": "RSA", "rsa-pss": "RSA", "ec": "ECDSA", "ed25519": "Ed25519",
                "ed448": "Ed448", "x25519": "X25519", "x448": "X448",
                "dsa": "DSA", "dh": "DH", "hmac": "HMAC", "aes": "AES",
            }.get(token.lower(), token)
            finding.usage = {
                "X25519": CryptoUsage.KEY_ESTABLISHMENT,
                "X448": CryptoUsage.KEY_ESTABLISHMENT,
                "DH": CryptoUsage.KEY_ESTABLISHMENT,
                "Ed25519": CryptoUsage.SIGNATURE,
                "Ed448": CryptoUsage.SIGNATURE,
                "ECDSA": CryptoUsage.SIGNATURE,
                "DSA": CryptoUsage.SIGNATURE,
                "AES": CryptoUsage.ENCRYPTION,
                "HMAC": CryptoUsage.MAC,
            }.get(finding.algorithm or "")
        else:
            finding.confidence = 0.6
            finding.extra["algorithm_determinable"] = False

        self._attach_options(call, src, finding)
        yield finding

    def _kdf_rules(
        self, call: Node, src: bytes, callee: str, leaf: str, imports: ImportTable
    ) -> Iterator[Finding]:
        if leaf not in _KDF_FUNCS:
            return
        if not self._has_node_crypto(callee, leaf, imports):
            return

        finding = Finding(
            rule_id="JS-AST-KDF-001",
            node=call,
            algorithm=_KDF_FUNCS[leaf],
            library="node:crypto",
            usage=CryptoUsage.KDF,
            confidence=0.9,
            raw_token=leaf,
            extra={"operation": leaf},
        )
        if _KDF_FUNCS[leaf] == "PBKDF2":
            iterations = self.int_value(self.find_argument(call, 2), src)
            if iterations is not None:
                finding.extra["iterations"] = iterations
            digest = self.string_value(self.find_argument(call, 4), src)
            if digest:
                probe = self.apply_composite(
                    Finding(rule_id=finding.rule_id, node=call), digest
                )
                finding.hash_algorithm = probe.hash_algorithm or probe.algorithm
        yield finding

    def _webcrypto_rules(
        self, call: Node, src: bytes, callee: str, leaf: str, imports: ImportTable
    ) -> Iterator[Finding]:
        """WebCrypto: crypto.subtle.encrypt({name: 'AES-GCM'}, ...)."""
        if "subtle" not in callee:
            return
        if leaf not in (
            "encrypt", "decrypt", "sign", "verify", "digest", "generateKey",
            "deriveKey", "deriveBits", "importKey", "exportKey", "wrapKey",
            "unwrapKey",
        ):
            return

        finding = Finding(
            rule_id="JS-AST-WEBCRYPTO-001",
            node=call,
            library="WebCrypto",
            confidence=0.9,
            extra={"operation": leaf, "api": "SubtleCrypto"},
        )

        # The algorithm is either a bare string or the `name` property of an object.
        token = None
        for arg in self.iter_arguments(call):
            token = self.string_value(arg, src)
            if token:
                break
            if arg.type == "object":
                token = self._object_string_property(arg, src, "name")
                if token:
                    self._attach_webcrypto_object(arg, src, finding)
                    break

        if token and token in _WEBCRYPTO_ALGOS:
            algo, usage, variant = _WEBCRYPTO_ALGOS[token]
            finding.algorithm = algo
            finding.usage = usage
            finding.raw_token = token
            if variant and variant in ("GCM", "CBC", "CTR", "KW"):
                finding.mode = variant
            elif variant:
                finding.variant = variant
        elif token:
            yield self.apply_composite(finding, token)
            return
        else:
            finding.confidence = 0.55
            finding.extra["algorithm_determinable"] = False

        yield finding

    def _jwt_rules(
        self, call: Node, src: bytes, callee: str, leaf: str, imports: ImportTable
    ) -> Iterator[Finding]:
        # `sign` and `verify` are also node:crypto signer methods. Requiring only
        # that jsonwebtoken appears somewhere in the file matched
        # `signer.sign(privateKey)` as a JWT operation -- a false positive inside a
        # genuine crypto file. The receiver has to actually be the JWT module.
        is_jsonwebtoken = leaf in ("sign", "verify", "decode") and self._receiver_is(
            callee, leaf, imports, "jsonwebtoken"
        )
        is_jose = leaf in (
            "setProtectedHeader", "SignJWT", "jwtVerify", "CompactSign",
        ) and (
            imports.has_module("jose") or self._receiver_is(callee, leaf, imports, "jose")
        )
        if not (is_jsonwebtoken or is_jose):
            return

        finding = Finding(
            rule_id="JS-AST-JWT-001",
            node=call,
            protocol="JWT",
            library="jsonwebtoken" if is_jsonwebtoken else "jose",
            confidence=0.85,
            extra={"operation": leaf},
        )

        token = None
        for arg in self.iter_arguments(call):
            if arg.type == "object":
                token = self._object_string_property(arg, src, "algorithm") or (
                    self._object_string_property(arg, src, "alg")
                )
                if token:
                    break
                array_tok = self._object_array_first_string(arg, src, "algorithms")
                if array_tok:
                    token = array_tok
                    break

        if token:
            yield self.apply_composite(finding, token)
        else:
            finding.confidence = 0.65
            finding.extra["algorithm_determinable"] = False
            yield finding

    def _cryptojs_rules(
        self, call: Node, src: bytes, callee: str, leaf: str, imports: ImportTable
    ) -> Iterator[Finding]:
        if not imports.has_module("crypto-js"):
            return
        parts = callee.split(".")
        if len(parts) < 2:
            return
        # Two shapes: `CryptoJS.AES.encrypt(...)` puts the algorithm second-to-last,
        # while `CryptoJS.MD5(...)` puts it last. Checking only one shape missed
        # every direct digest call.
        if parts[-1] in _CRYPTOJS_ALGOS:
            algo_part = parts[-1]
            leaf = "digest"
        elif parts[-2] in _CRYPTOJS_ALGOS:
            algo_part = parts[-2]
        else:
            return

        usage = {
            "encrypt": CryptoUsage.ENCRYPTION,
            "decrypt": CryptoUsage.ENCRYPTION,
        }.get(leaf)
        if usage is None:
            usage = (
                CryptoUsage.MAC
                if algo_part.startswith("Hmac")
                else CryptoUsage.KDF
                if algo_part == "PBKDF2"
                else CryptoUsage.HASHING
            )

        finding = Finding(
            rule_id="JS-AST-CRYPTOJS-001",
            node=call,
            algorithm=_CRYPTOJS_ALGOS[algo_part],
            library="crypto-js",
            usage=usage,
            confidence=0.9,
            raw_token=algo_part,
            extra={"operation": leaf},
        )
        if algo_part.startswith("Hmac"):
            probe = self.apply_composite(
                Finding(rule_id=finding.rule_id, node=call), algo_part
            )
            finding.hash_algorithm = probe.hash_algorithm
        yield finding

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _receiver_is(
        callee: str, leaf: str, imports: ImportTable, module: str
    ) -> bool:
        """True when this call is made *on* the named module.

        Either `jwt.sign(...)` where `jwt` is bound to the module, or a bare
        `sign(...)` destructured from it. A method of the same name on an unrelated
        object is correctly rejected.
        """
        if "." in callee:
            head = callee.split(".")[0]
            return imports.modules.get(head) == module
        return imports.symbols.get(leaf, (None, None))[0] == module

    @staticmethod
    def _has_node_crypto(callee: str, leaf: str, imports: ImportTable) -> bool:
        """True only when this specific call is made *on* node:crypto.

        A previous version short-circuited on ``imports.has_module("node:crypto")``
        before looking at the receiver, which made the receiver check below dead
        whenever the module was imported anywhere in the file. The effect was that in
        any crypto-using file, ``logger.createHash(label)`` became a 0.95-confidence
        finding whose ``algorithm`` was whatever string was passed -- fabricating an
        algorithm from a call that performs no cryptography. The receiver is now
        required, which is what the false-positive suppression actually depends on.
        """
        if "." in callee:
            # `crypto.createHash(...)`: the receiver root must be bound to the module.
            head = callee.split(".")[0]
            return imports.modules.get(head) == "node:crypto"
        # Bare `createHash(...)`: the symbol itself must have been imported from it.
        local = callee.split(".")[-1]
        return (
            imports.symbols.get(local, (None, None))[0] == "node:crypto"
            or imports.symbols.get(leaf, (None, None))[0] == "node:crypto"
        )

    def _object_string_property(
        self, obj: Node, src: bytes, key: str
    ) -> str | None:
        for child in self.walk(obj):
            if child.type != "pair":
                continue
            k = self.text(child.child_by_field_name("key"), src).strip("\"'")
            if k == key:
                return self.string_value(child.child_by_field_name("value"), src)
        return None

    def _object_array_first_string(
        self, obj: Node, src: bytes, key: str
    ) -> str | None:
        for child in self.walk(obj):
            if child.type != "pair":
                continue
            k = self.text(child.child_by_field_name("key"), src).strip("\"'")
            if k != key:
                continue
            value = child.child_by_field_name("value")
            if value is None:
                return None
            for sub in value.children:
                token = self.string_value(sub, src)
                if token:
                    return token
        return None

    def _attach_webcrypto_object(self, obj: Node, src: bytes, finding: Finding) -> None:
        """Pull modulusLength / namedCurve / length out of a WebCrypto options object."""
        for child in self.walk(obj):
            if child.type != "pair":
                continue
            key = self.text(child.child_by_field_name("key"), src).strip("\"'")
            value = child.child_by_field_name("value")
            if key in ("modulusLength", "length") and finding.key_size is None:
                size = self.int_value(value, src)
                if size is not None:
                    finding.key_size = size
                    finding.extra["key_size_source"] = f"literal {key}"
            elif key == "namedCurve":
                name = self.string_value(value, src)
                if name:
                    mapped = _NAMED_CURVES.get(name, _NAMED_CURVES.get(name.lower()))
                    if mapped:
                        finding.curve = mapped
                        if finding.key_size is None:
                            finding.key_size = _CURVE_BITS.get(mapped)
                            finding.extra["key_size_source"] = (
                                f"implied by curve {mapped}"
                            )
            elif key == "hash":
                name = self.string_value(value, src) or self._object_string_property(
                    value, src, "name"
                ) if value is not None else None
                if name:
                    probe = self.apply_composite(
                        Finding(rule_id=finding.rule_id, node=obj), name
                    )
                    finding.hash_algorithm = probe.hash_algorithm or probe.algorithm

    def _attach_options(self, call: Node, src: bytes, finding: Finding) -> None:
        """Read key parameters from a generateKeyPair options object."""
        for arg in self.iter_arguments(call):
            if arg.type != "object":
                continue
            for child in self.walk(arg):
                if child.type != "pair":
                    continue
                key = self.text(child.child_by_field_name("key"), src).strip("\"'")
                value = child.child_by_field_name("value")
                if key == "modulusLength" and finding.key_size is None:
                    size = self.int_value(value, src)
                    if size is not None:
                        finding.key_size = size
                        finding.extra["key_size_source"] = "literal modulusLength"
                    else:
                        finding.extra["key_size_source"] = "non-literal modulusLength"
                elif key == "namedCurve":
                    name = self.string_value(value, src)
                    if name:
                        mapped = _NAMED_CURVES.get(name, _NAMED_CURVES.get(name.lower()))
                        if mapped:
                            finding.curve = mapped
                            if finding.key_size is None:
                                finding.key_size = _CURVE_BITS.get(mapped)
                                finding.extra["key_size_source"] = (
                                    f"implied by curve {mapped}"
                                )
                elif key == "divisorLength" and finding.key_size is None:
                    size = self.int_value(value, src)
                    if size is not None:
                        finding.extra["divisor_length"] = size


class JavaScriptAnalyzer(_JsFamilyAnalyzer):
    language = "javascript"
    extensions = (".js", ".mjs", ".cjs", ".jsx")
    _grammar = staticmethod(tsjs.language)


class TypeScriptAnalyzer(_JsFamilyAnalyzer):
    """TypeScript. Uses the dedicated TS grammar, not the JavaScript one.

    Verified necessary: the JavaScript grammar produced 22 ERROR nodes on a
    representative `.ts` file (interfaces, type annotations, enums, generics), which
    would have silently dropped findings from those regions of the tree.
    """

    language = "typescript"
    extensions = (".ts", ".mts", ".cts")
    _grammar = staticmethod(tsts.language_typescript)


class TsxAnalyzer(_JsFamilyAnalyzer):
    """TSX. A distinct grammar again -- JSX syntax needs its own parser.

    Reported as language ``typescript`` because that is what a scan request names; the
    grammar used is recorded on each finding so the distinction is not lost.
    """

    language = "typescript"
    extensions = (".tsx",)
    _grammar = staticmethod(tsts.language_tsx)
