"""Java cryptographic API analyzer.

Covers the Java Cryptography Architecture (`Cipher`, `Signature`, `MessageDigest`,
`Mac`, `KeyPairGenerator`, `KeyGenerator`, `SecretKeyFactory`, `SSLContext`),
BouncyCastle and JJWT.

Java is where composite algorithm tokens matter most: the JCA passes algorithm
selection as a *string* to a factory method, so `Signature.getInstance("SHA256withRSA")`
carries the digest and the signing algorithm in one argument. Decomposing that
correctly is the whole point of :mod:`app.scanner.composite`, and getting it backwards
was the Stage 1 defect this analyzer is built to avoid.
"""

from __future__ import annotations

from collections.abc import Iterator

import tree_sitter_java as tsjava
from tree_sitter import Language, Node

from ...models.enums import CryptoUsage
from .ast_base import Finding, ImportTable, TreeSitterAnalyzer

#: JCA factory methods, and the cryptographic role each one implies.
#:
#: The role comes from the *factory*, which is a strong structural signal:
#: `Signature.getInstance` is a signature no matter what string it is handed.
_JCA_FACTORIES: dict[str, tuple[CryptoUsage | None, str]] = {
    "Cipher": (CryptoUsage.ENCRYPTION, "JAVA-AST-CIPHER-001"),
    "Signature": (CryptoUsage.SIGNATURE, "JAVA-AST-SIGNATURE-001"),
    "MessageDigest": (CryptoUsage.HASHING, "JAVA-AST-DIGEST-001"),
    "Mac": (CryptoUsage.MAC, "JAVA-AST-MAC-001"),
    "KeyPairGenerator": (None, "JAVA-AST-KEYPAIRGEN-001"),
    "KeyGenerator": (CryptoUsage.ENCRYPTION, "JAVA-AST-KEYGEN-001"),
    "SecretKeyFactory": (CryptoUsage.KDF, "JAVA-AST-SECRETKEYFACTORY-001"),
    "KeyAgreement": (CryptoUsage.KEY_ESTABLISHMENT, "JAVA-AST-KEYAGREEMENT-001"),
    "KeyFactory": (None, "JAVA-AST-KEYFACTORY-001"),
    "SSLContext": (CryptoUsage.KEY_ESTABLISHMENT, "JAVA-AST-TLS-001"),
    "CertificateFactory": (CryptoUsage.CERTIFICATE, "JAVA-AST-CERT-001"),
    "TrustManagerFactory": (CryptoUsage.CERTIFICATE, "JAVA-AST-TRUSTMANAGER-001"),
    "KeyManagerFactory": (CryptoUsage.CERTIFICATE, "JAVA-AST-KEYMANAGER-001"),
    "SecureRandom": (CryptoUsage.RANDOM, "JAVA-AST-RANDOM-001"),
}

#: Constructors that name a curve or algorithm parameter directly.
_PARAM_SPECS = {
    "ECGenParameterSpec": "curve",
    "RSAKeyGenParameterSpec": "rsa_params",
    "DHParameterSpec": "dh_params",
    "PBEKeySpec": "pbe_params",
    "IvParameterSpec": "iv",
    "GCMParameterSpec": "gcm",
    "SecretKeySpec": "secret_key",
    "DESKeySpec": "des_key",
}

#: Curve names as they appear in ECGenParameterSpec, mapped to their designation.
_CURVE_NAMES = {
    "secp256r1": "P-256", "secp384r1": "P-384", "secp521r1": "P-521",
    "secp256k1": "secp256k1", "secp224r1": "P-224", "secp192r1": "P-192",
    "prime256v1": "P-256", "prime192v1": "P-192",
    "P-256": "P-256", "P-384": "P-384", "P-521": "P-521",
    "brainpoolP256r1": "brainpoolP256r1",
    "Ed25519": "Curve25519", "X25519": "Curve25519",
}

_CURVE_BITS = {
    "P-192": 192, "P-224": 224, "P-256": 256, "P-384": 384, "P-521": 521,
    "secp256k1": 256, "Curve25519": 255, "Curve448": 448,
}

_TLS_PROTOCOLS = {"TLS", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3", "SSL", "SSLv3",
                  "DTLS", "DTLSv1.2"}

#: Package prefixes whose classes are genuine JCA / provider factories. A class with a
#: matching simple name from anywhere else is a different class entirely, and its
#: arguments say nothing about cryptography.
_JCA_PACKAGES = (
    "java.security",
    "javax.crypto",
    "javax.net.ssl",
    "org.bouncycastle",
)


class JavaAnalyzer(TreeSitterAnalyzer):
    language = "java"
    extensions = (".java",)

    def _build_language(self) -> Language:
        return Language(tsjava.language())

    # ------------------------------------------------------------------ imports
    def collect_imports(self, root: Node, src: bytes) -> ImportTable:
        table = ImportTable()
        for node in self.walk(root):
            if node.type != "import_declaration":
                continue
            text = self.text(node, src)
            fq = text.removeprefix("import").removeprefix("static").strip().rstrip(";").strip()
            if not fq:
                continue
            simple = fq.split(".")[-1]
            table.symbols[simple] = (fq.rsplit(".", 1)[0] if "." in fq else fq, fq)
            table.modules[simple] = fq
        return table

    # ----------------------------------------------------------------- findings
    def find_crypto(
        self, root: Node, src: bytes, imports: ImportTable
    ) -> Iterator[Finding]:
        # Pass 1: map variables that hold a JCA factory result, so a later
        # initialize() call can be attributed to the algorithm it configures.
        key_sizes = self._collect_initialize_sizes(root, src)

        for node in self.walk(root):
            if node.type == "method_invocation":
                for finding in self._method_rules(node, src, imports):
                    self._apply_linked_key_size(finding, node, src, key_sizes)
                    yield finding
            elif node.type == "object_creation_expression":
                yield from self._constructor_rules(node, src, imports)

    def _collect_initialize_sizes(
        self, root: Node, src: bytes
    ) -> dict[tuple[int, str], tuple[int, Node]]:
        """Map (enclosing scope, variable name) -> (key size, node).

        Scoped to the enclosing method rather than to the file. Name-only scoping is
        too coarse in practice: reusing `generator` across two methods with different
        key sizes is entirely normal, and a file-wide map either has to guess or
        abandon the link. Keying on the enclosing declaration resolves that exactly.

        A genuine conflict within one scope -- the same variable initialised twice
        with different sizes -- is still dropped rather than guessed at.
        """
        sizes: dict[tuple[int, str], tuple[int, Node]] = {}
        conflicting: set[tuple[int, str]] = set()

        for node in self.walk(root):
            if node.type != "method_invocation":
                continue
            if self.text(node.child_by_field_name("name"), src) not in (
                "initialize",
                "init",
            ):
                continue
            obj = node.child_by_field_name("object")
            if obj is None or obj.type != "identifier":
                continue
            size = self.int_value(self.find_argument(node, 0), src)
            if size is None or size < 128:
                continue
            key = (self._scope_id(node), self.text(obj, src))
            if key in sizes and sizes[key][0] != size:
                conflicting.add(key)
                continue
            sizes[key] = (size, node)

        for key in conflicting:
            sizes.pop(key, None)
        return sizes

    @staticmethod
    def _scope_id(node: Node) -> int:
        """Identify the enclosing method or constructor body.

        Returns the node id of the nearest enclosing declaration, or 0 for
        file-level code, so two same-named variables in different methods do not
        collide.
        """
        current: Node | None = node
        while current is not None:
            if current.type in (
                "method_declaration",
                "constructor_declaration",
                "static_initializer",
                "compact_constructor_declaration",
                "lambda_expression",
            ):
                return current.id
            current = current.parent
        return 0

    def _apply_linked_key_size(
        self,
        finding: Finding,
        call: Node,
        src: bytes,
        key_sizes: dict[tuple[int, str], tuple[int, Node]],
    ) -> None:
        """Attach a key size observed on a later initialize() of the same variable."""
        if finding.key_size is not None or finding.algorithm is None:
            return
        target = self._assigned_variable(call, src)
        if target is None:
            return
        entry = key_sizes.get((self._scope_id(call), target))
        if entry is None:
            return
        size, size_node = entry
        finding.key_size = size
        finding.extra["key_size_source"] = (
            f"initialize({size}) on variable {target!r} at line "
            f"{size_node.start_point[0] + 1}"
        )

    def _assigned_variable(self, call: Node, src: bytes) -> str | None:
        """Name of the variable this call's result is assigned to, if any."""
        node: Node | None = call
        for _ in range(4):  # bounded walk up; the declarator is always close
            node = node.parent if node is not None else None
            if node is None:
                return None
            if node.type == "variable_declarator":
                name = node.child_by_field_name("name")
                return self.text(name, src) if name is not None else None
            if node.type == "assignment_expression":
                left = node.child_by_field_name("left")
                return self.text(left, src) if left is not None else None
        return None

    # -------------------------------------------------------------------- rules
    def _method_rules(
        self, call: Node, src: bytes, imports: ImportTable
    ) -> Iterator[Finding]:
        name = self.text(call.child_by_field_name("name"), src)
        obj = self.text(call.child_by_field_name("object"), src)

        if name == "getInstance":
            yield from self._get_instance(call, src, obj, imports)
            return

        # JJWT builder chain: Jwts.builder()...signWith(key, SignatureAlgorithm.HS256)
        if name in ("signWith", "verifyWith", "setSigningKey"):
            yield from self._jjwt_rules(call, src, name, imports)
            return

        # `initialize(N)` on its own carries a key size but no algorithm, which the
        # assessment layer cannot interpret. It is linked back to the getInstance()
        # finding in find_crypto(); no separate finding is emitted, because evidence
        # naming no primitive is noise rather than information.
        if name in ("initialize", "init") and not (obj and "SSLContext" in obj):
            return

        if name == "init" and obj and "SSLContext" in obj:
            yield Finding(
                rule_id="JAVA-AST-TLS-INIT-001",
                node=call,
                protocol="TLS",
                library="java.security",
                usage=CryptoUsage.KEY_ESTABLISHMENT,
                confidence=0.7,
                extra={"operation": "tls_context_init"},
            )

    def _get_instance(
        self, call: Node, src: bytes, obj: str, imports: ImportTable
    ) -> Iterator[Finding]:
        """Handle `X.getInstance("token")` -- the core JCA pattern."""
        factory = obj.split(".")[-1] if obj else ""
        if factory not in _JCA_FACTORIES:
            return
        # A simple name is only a JCA factory if it actually resolves to one. A user
        # class named `Signature`, or an import of `com.example.audit.Signature`, has
        # the same simple name; treating it as JCA wrote its string argument into
        # `algorithm` at full confidence, inventing an algorithm from code that
        # performs no cryptography.
        if not self._resolves_to_jca(obj, factory, imports):
            return

        usage, rule_id = _JCA_FACTORIES[factory]
        token = self.string_value(self.find_argument(call, 0), src)

        finding = Finding(
            rule_id=rule_id,
            node=call,
            usage=usage,
            library=self._library(imports),
            confidence=0.95,
            extra={"jca_factory": factory},
        )

        # A provider name in the second argument attributes the implementation.
        provider = self.string_value(self.find_argument(call, 1), src)
        if provider:
            finding.extra["provider"] = provider
            if provider.upper() in ("BC", "BCFIPS"):
                finding.library = "BouncyCastle"

        if token is None:
            # getInstance called with a variable or constant. The factory still tells
            # us the role, which is worth reporting -- but no algorithm is claimed.
            finding.confidence = 0.55
            finding.extra["algorithm_determinable"] = False
            if factory == "SSLContext":
                finding.protocol = "TLS"
            yield finding
            return

        if factory == "SSLContext" or token in _TLS_PROTOCOLS:
            finding.protocol = "TLS" if not token.startswith("DTLS") else "DTLS"
            finding.raw_token = token
            finding.extra["protocol_version"] = token
            # A TLS context does not reveal the negotiated suite, so no algorithm is
            # asserted. The knowledge base declares no implied algorithms for TLS
            # precisely so this cannot be fabricated downstream.
            yield finding
            return

        yield self.apply_composite(finding, token)

    def _constructor_rules(
        self, node: Node, src: bytes, imports: ImportTable
    ) -> Iterator[Finding]:
        type_node = node.child_by_field_name("type")
        type_name = self.text(type_node, src).split(".")[-1].split("<")[0]

        if type_name not in _PARAM_SPECS:
            return
        kind = _PARAM_SPECS[type_name]

        if kind == "curve":
            name = self.string_value(self.find_argument(node, 0), src)
            if name and name in _CURVE_NAMES:
                curve = _CURVE_NAMES[name]
                yield Finding(
                    rule_id="JAVA-AST-EC-CURVE-001",
                    node=node,
                    algorithm="ECDSA",
                    curve=curve,
                    key_size=_CURVE_BITS.get(curve),
                    library=self._library(imports),
                    confidence=0.8,
                    raw_token=name,
                    extra={
                        "key_size_source": f"implied by curve {curve}",
                        "note": (
                            "Curve named in an ECGenParameterSpec. The algorithm is "
                            "recorded as ECDSA because that is the common use of this "
                            "spec; a KeyAgreement call site would indicate ECDH."
                        ),
                    },
                )
            return

        if kind == "rsa_params":
            size = self.int_value(self.find_argument(node, 0), src)
            yield Finding(
                rule_id="JAVA-AST-RSA-PARAMS-001",
                node=node,
                algorithm="RSA",
                key_size=size,
                library=self._library(imports),
                confidence=0.85,
                extra={
                    "key_size_source": "RSAKeyGenParameterSpec literal"
                    if size
                    else "non-literal"
                },
            )
            return

        if kind == "des_key":
            yield Finding(
                rule_id="JAVA-AST-DES-KEYSPEC-001",
                node=node,
                algorithm="DES",
                usage=CryptoUsage.ENCRYPTION,
                library=self._library(imports),
                confidence=0.9,
            )
            return

        if kind == "secret_key":
            # SecretKeySpec(bytes, "AES") names the algorithm in the second argument.
            token = self.string_value(self.find_argument(node, 1), src)
            if token:
                finding = Finding(
                    rule_id="JAVA-AST-SECRETKEYSPEC-001",
                    node=node,
                    usage=CryptoUsage.ENCRYPTION,
                    library=self._library(imports),
                    confidence=0.85,
                )
                yield self.apply_composite(finding, token)
            return

        if kind == "gcm":
            tag_bits = self.int_value(self.find_argument(node, 0), src)
            yield Finding(
                rule_id="JAVA-AST-GCM-PARAMS-001",
                node=node,
                mode="GCM",
                usage=CryptoUsage.ENCRYPTION,
                library=self._library(imports),
                confidence=0.6,
                extra={"tag_length_bits": tag_bits} if tag_bits else {},
            )
            return

        if kind == "pbe_params":
            iterations = self.int_value(self.find_argument(node, 2), src)
            key_length = self.int_value(self.find_argument(node, 3), src)
            yield Finding(
                rule_id="JAVA-AST-PBE-PARAMS-001",
                node=node,
                algorithm="PBKDF2",
                key_size=key_length,
                usage=CryptoUsage.KDF,
                library=self._library(imports),
                confidence=0.7,
                extra={"iterations": iterations} if iterations else {},
            )

    def _jjwt_rules(
        self, call: Node, src: bytes, method: str, imports: ImportTable
    ) -> Iterator[Finding]:
        finding = Finding(
            rule_id="JAVA-AST-JWT-001",
            node=call,
            protocol="JWT",
            library="JJWT",
            confidence=0.85,
            extra={"operation": method},
        )
        # SignatureAlgorithm.RS256 / Jwts.SIG.RS256 -- the enum member is the alg id.
        for arg in self.iter_arguments(call):
            text = self.text(arg, src)
            member = text.split(".")[-1].strip()
            if (member and member.isupper()) or member in ("EdDSA",):
                probe = self.apply_composite(
                    Finding(rule_id=finding.rule_id, node=call), member
                )
                if probe.algorithm and probe.extra.get("composite_grammar") != "unparsed":
                    finding.algorithm = probe.algorithm
                    finding.hash_algorithm = probe.hash_algorithm
                    finding.usage = probe.usage
                    finding.raw_token = member
                    finding.extra["composite_grammar"] = probe.extra.get(
                        "composite_grammar"
                    )
                    break
        if finding.algorithm is None:
            finding.confidence = 0.65
            finding.extra["algorithm_determinable"] = False
        yield finding

    # ------------------------------------------------------------------ helpers
    @staticmethod
    def _resolves_to_jca(obj: str, factory: str, imports: ImportTable) -> bool:
        """Check that a factory-shaped receiver really is the JDK or provider class.

        Three cases:

        * **Fully qualified** (``java.security.Signature``) -- check the package
          directly; the name carries its own answer.
        * **A simple name the file imports** -- check where that import points. An
          import of ``com.example.audit.Signature`` means ``Signature`` is *that*
          class, not the JDK one.
        * **A simple name with no import** -- reject. JCA classes always require an
          import, so an unimported ``Signature`` is a same-package user class.

        Rejecting the unimported case risks a false negative only for code that
        cannot compile, whereas accepting it fabricates an algorithm from arbitrary
        user code -- so the trade is clearly one-sided.
        """
        if "." in obj:
            return obj.startswith(_JCA_PACKAGES)

        imported = imports.modules.get(factory)
        if imported is None:
            return False
        return imported.startswith(_JCA_PACKAGES)

    @staticmethod
    def _library(imports: ImportTable) -> str | None:
        """Attribute a call to a library from the file's imports.

        BouncyCastle is checked first: when both it and the JDK APIs are imported, the
        BouncyCastle provider is usually the one in use, and reporting the more
        specific library is more useful than reporting the platform default.
        """
        if imports.has_module("org.bouncycastle"):
            return "BouncyCastle"
        for module in (*imports.modules.values(), *(m for m, _ in imports.symbols.values())):
            if module.startswith("org.bouncycastle"):
                return "BouncyCastle"
            if module.startswith("io.jsonwebtoken"):
                return "JJWT"
        for module in imports.modules.values():
            if module.startswith(("javax.crypto", "java.security", "javax.net.ssl")):
                return "java.security"
        return None
