"""Semantic decomposition of composite cryptographic algorithm tokens.

Cryptographic libraries name algorithms with composite strings that pack several
primitives into one token::

    SHA256withRSA           JCA signature: digest + signing algorithm
    AES/GCM/NoPadding       JCA cipher transformation: cipher / mode / padding
    HmacSHA256              JCA MAC: construction + inner digest
    PBKDF2WithHmacSHA256    JCA KDF: outer KDF + PRF
    RSA-SHA256              OpenSSL / Node.js signature
    aes-256-gcm             OpenSSL cipher: cipher + key bits + mode
    RS256 / ES256 / HS256   JWS "alg" (RFC 7518)
    ECDH-ES+A128KW          JWE key management (RFC 7518)

This module parses that **token grammar** and returns the parts in their structural
roles. That is parsing, not classification: it reports "the signing algorithm token is
RSA and the digest token is SHA256", never "RSA is quantum-vulnerable". Mapping a token
to a canonical algorithm and a quantum classification remains the knowledge base's job.

Why a real parser rather than substring matching
------------------------------------------------
Stage 1 resolved composites by finding the longest known alias inside the token. That
resolved ``SHA256withRSA`` to **SHA-256**, because ``sha256`` (6 chars) is longer than
``rsa`` (3). The consequence was material: an RSA signature would have been classified
QUANTUM_IMPACT instead of QUANTUM_VULNERABLE -- silently under-reporting the exact kind
of finding ECDAT exists to surface.

Length is not a proxy for cryptographic significance. These forms have a *grammar*, and
each production says which part fills which role. So each is matched explicitly, and a
token matching no known form is reported as unparsed rather than guessed at.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from ..models.enums import CryptoUsage


@dataclass(frozen=True)
class CompositeParts:
    """Structural decomposition of one algorithm token.

    Every field holds a token **as observed** (case preserved), not a canonical id.
    Normalisation happens in the knowledge base, so improving alias handling later
    re-interprets stored evidence without a rescan.
    """

    raw_token: str
    """The composite exactly as it appeared in source. Always preserved."""

    algorithm: str | None = None
    """The primary algorithm token -- for a signature, the *signing* algorithm."""

    hash_algorithm: str | None = None
    mode: str | None = None
    padding: str | None = None
    key_size: int | None = None
    """Only when the token itself states it, e.g. ``aes-256-gcm``. Never inferred."""

    curve: str | None = None
    usage_hint: CryptoUsage | None = None
    """Role implied by the token *form*, e.g. ``Hmac*`` implies MAC. A call-site
    observation always outranks this."""

    mgf: str | None = None
    """Mask generation function, e.g. MGF1 in RSASSA-PSS."""

    grammar: str = "unparsed"
    """Which production matched. Recorded so a finding can be traced to a rule."""

    notes: tuple[str, ...] = field(default_factory=tuple)

    @property
    def parsed(self) -> bool:
        return self.grammar != "unparsed"

    @property
    def is_composite(self) -> bool:
        """True when the token genuinely named more than one primitive."""
        return sum(
            1
            for v in (self.algorithm, self.hash_algorithm, self.mode, self.padding)
            if v
        ) > 1


# ---------------------------------------------------------------------------
# JWS / JWE algorithm identifiers (RFC 7518).
#
# These are opaque codes: "RS256" is not decomposable by any general rule, it is
# simply *defined* as RSASSA-PKCS1-v1_5 with SHA-256. A lookup is the correct
# representation of a registry, and this is a registry.
#
# Values are observed-style tokens, not canonical KB ids -- the knowledge base still
# performs resolution.
# ---------------------------------------------------------------------------
_JOSE_SIGNATURE: dict[str, tuple[str, str | None, str | None]] = {
    # alg     -> (algorithm, hash, variant)
    "HS256": ("HMAC", "SHA-256", None),
    "HS384": ("HMAC", "SHA-384", None),
    "HS512": ("HMAC", "SHA-512", None),
    "RS256": ("RSA", "SHA-256", "PKCS1-v1_5"),
    "RS384": ("RSA", "SHA-384", "PKCS1-v1_5"),
    "RS512": ("RSA", "SHA-512", "PKCS1-v1_5"),
    "PS256": ("RSA", "SHA-256", "PSS"),
    "PS384": ("RSA", "SHA-384", "PSS"),
    "PS512": ("RSA", "SHA-512", "PSS"),
    "ES256": ("ECDSA", "SHA-256", "P-256"),
    "ES384": ("ECDSA", "SHA-384", "P-384"),
    "ES512": ("ECDSA", "SHA-512", "P-521"),
    "ES256K": ("ECDSA", "SHA-256", "secp256k1"),
    "EdDSA": ("Ed25519", None, None),
}

_JOSE_ENCRYPTION: dict[str, tuple[str, int | None, str | None, CryptoUsage]] = {
    # alg/enc -> (algorithm, key_size, mode, usage)
    "A128GCM": ("AES", 128, "GCM", CryptoUsage.ENCRYPTION),
    "A192GCM": ("AES", 192, "GCM", CryptoUsage.ENCRYPTION),
    "A256GCM": ("AES", 256, "GCM", CryptoUsage.ENCRYPTION),
    "A128CBC-HS256": ("AES", 128, "CBC", CryptoUsage.ENCRYPTION),
    "A192CBC-HS384": ("AES", 192, "CBC", CryptoUsage.ENCRYPTION),
    "A256CBC-HS512": ("AES", 256, "CBC", CryptoUsage.ENCRYPTION),
    "A128KW": ("AES", 128, "KW", CryptoUsage.KEY_ESTABLISHMENT),
    "A192KW": ("AES", 192, "KW", CryptoUsage.KEY_ESTABLISHMENT),
    "A256KW": ("AES", 256, "KW", CryptoUsage.KEY_ESTABLISHMENT),
    "A128GCMKW": ("AES", 128, "GCMKW", CryptoUsage.KEY_ESTABLISHMENT),
    "A256GCMKW": ("AES", 256, "GCMKW", CryptoUsage.KEY_ESTABLISHMENT),
    "RSA-OAEP": ("RSA", None, "OAEP", CryptoUsage.KEY_ESTABLISHMENT),
    "RSA-OAEP-256": ("RSA", None, "OAEP", CryptoUsage.KEY_ESTABLISHMENT),
    "RSA1_5": ("RSA", None, "PKCS1-v1_5", CryptoUsage.KEY_ESTABLISHMENT),
    "ECDH-ES": ("ECDH", None, None, CryptoUsage.KEY_ESTABLISHMENT),
    "dir": ("", None, None, CryptoUsage.ENCRYPTION),
}

#: JCA cipher modes. Needed to tell a mode from a padding in a transformation string,
#: since both occupy positional slots and neither is self-identifying.
_CIPHER_MODES = frozenset(
    {
        "ECB", "CBC", "CFB", "CFB8", "OFB", "CTR", "CTS", "GCM", "CCM", "OCB",
        "XTS", "EAX", "SIV", "KW", "KWP", "NONE", "POLY1305", "GCM-SIV",
    }
)

#: OpenSSL-style cipher modes as they appear lowercase in names like `aes-256-gcm`.
_OPENSSL_MODES = frozenset(
    {"gcm", "cbc", "ecb", "ctr", "cfb", "cfb1", "cfb8", "ofb", "ccm", "ocb",
     "xts", "wrap", "poly1305", "siv"}
)

# Precompiled patterns, most specific first.
_RE_JCA_SIGNATURE = re.compile(
    r"^(?P<digest>[A-Za-z0-9\-_]+?)with(?P<algo>[A-Za-z0-9\-_]+?)"
    r"(?:and(?P<mgf>MGF1[A-Za-z0-9\-]*))?$",
    re.IGNORECASE,
)
_RE_JCA_KDF = re.compile(
    r"^(?P<kdf>PBKDF2|PBEWith[A-Za-z0-9]*?)With(?P<prf>[A-Za-z0-9\-_]+)$",
    re.IGNORECASE,
)
_RE_JCA_MAC = re.compile(
    r"^(?P<ctor>Hmac|HMAC[-_]?)(?P<digest>(?:SHA|MD|RIPEMD|BLAKE|SM)[A-Za-z0-9\-_/]*)$",
    re.IGNORECASE,
)
#: Poly1305 is a whole primitive name, not a construction wrapping a digest.
#: Treating "Poly" as a constructor prefix split it into algorithm="Poly" plus a
#: fabricated hash_algorithm="1305".
_RE_POLY1305 = re.compile(r"^Poly1305(?:[-_](?P<cipher>[A-Za-z0-9]+))?$", re.IGNORECASE)
_RE_OPENSSL_SIG = re.compile(
    r"^(?P<algo>RSA|DSA|ECDSA|EC)[-_](?P<digest>SHA[0-9]{0,3}|SHA3[-_][0-9]{3}|MD5|"
    r"RIPEMD160)$",
    re.IGNORECASE,
)
_RE_OID_STYLE_SIG = re.compile(
    r"^(?P<digest>sha[0-9]{1,3}|md[245]|sha3[-_]?[0-9]{3})"
    r"With(?P<algo>RSA|DSA|ECDSA)(?:Encryption)?$",
    re.IGNORECASE,
)
_RE_ECDSA_WITH = re.compile(
    r"^ecdsa[-_]with[-_](?P<digest>SHA[0-9]{0,3})$", re.IGNORECASE
)
_RE_OPENSSL_CIPHER = re.compile(
    r"^(?P<algo>des-ede3|des-ede|des3|aes|camellia|aria|chacha20|seed|blowfish|bf|"
    r"rc2|rc4|idea|sm4|des)(?:[-_](?P<bits>\d{2,4}))?(?:[-_](?P<mode>[a-z0-9]+))?"
    r"(?:[-_](?P<extra>[a-z0-9]+))?$",
    re.IGNORECASE,
)
_RE_KEYSIZE_SUFFIX = re.compile(
    r"^(?P<algo>AES|ARIA|CAMELLIA|SEED|SM4)[-_]?(?P<bits>128|192|256|512)$",
    re.IGNORECASE,
)
#: SHA-2 truncated variants. The "/" separates output length from construction.
_RE_SHA_TRUNCATED = re.compile(
    r"^SHA[-_]?(?P<outer>512|256)/(?P<inner>224|256)$", re.IGNORECASE
)
_RE_SHA_FAMILY = re.compile(
    r"^(?P<fam>SHA|SHA3|SHAKE)[-_]?(?P<bits>1|224|256|384|512|512/224|512/256)$",
    re.IGNORECASE,
)
#: MD-family and RIPEMD digests, so `createHash('md5')` reports MD5 rather than the
#: lowercase spelling. Consistent spelling makes evidence groupable; the knowledge
#: base resolves either form regardless.
_RE_MD_FAMILY = re.compile(r"^(?P<fam>MD|RIPEMD)[-_]?(?P<bits>2|4|5|128|160|256|320)$",
                           re.IGNORECASE)


def _normalise_digest_token(token: str) -> str:
    """Tidy an observed digest token to a conventional spelling.

    ``SHA256`` becomes ``SHA-256`` and ``sha3_256`` becomes ``SHA3-256``. This is
    *spelling*, not classification: the knowledge base already resolves either form,
    and a consistent spelling makes evidence easier to read and group. Anything
    unrecognised is returned untouched rather than forced into a shape.
    """
    t = token.strip()
    if t.upper() in {"NONE", ""}:
        return t
    m = _RE_SHA_TRUNCATED.match(t)
    if m:
        return f"SHA-{m.group('outer')}/{m.group('inner')}"
    m = _RE_SHA_FAMILY.match(t)
    if m:
        fam = m.group("fam").upper()
        bits = m.group("bits")
        if fam == "SHA" and bits == "1":
            return "SHA-1"
        return f"{fam}-{bits}"
    m = _RE_MD_FAMILY.match(t)
    if m:
        fam = m.group("fam").upper()
        return f"{fam}{m.group('bits')}" if fam == "MD" else f"{fam}-{m.group('bits')}"
    return t


def parse_composite(token: str) -> CompositeParts:
    """Decompose a composite algorithm token into its structural parts.

    Returns ``CompositeParts`` with ``grammar == "unparsed"`` when no known form
    matches. An unparsed token is *not* an error: the raw token is still emitted as
    evidence and the knowledge base gets its chance to resolve it. Guessing here would
    be worse than declining.
    """
    raw = token.strip().strip("\"'")
    if not raw:
        return CompositeParts(raw_token=token)

    # ---- JOSE registries (exact, case-sensitive for signature algs) -----------
    if raw in _JOSE_SIGNATURE:
        algo, digest, variant = _JOSE_SIGNATURE[raw]
        curve = variant if variant and variant.startswith(("P-", "secp")) else None
        # JWS calls this field the "signature", but HS* is HMAC: a symmetric MAC
        # with a shared key and no non-repudiation. Reporting it as a signature
        # would overstate what it provides, and the role feeds risk scoring.
        is_mac = algo == "HMAC"
        return CompositeParts(
            raw_token=raw,
            algorithm=algo,
            hash_algorithm=digest,
            padding=variant if variant and curve is None else None,
            curve=curve,
            usage_hint=CryptoUsage.MAC if is_mac else CryptoUsage.SIGNATURE,
            grammar="jose_jws_alg",
            notes=(
                f"JWS 'alg' value {raw} per RFC 7518."
                + (
                    " JWS names this field the signature, but HMAC is a symmetric"
                    " MAC: it authenticates with a shared key and provides no"
                    " non-repudiation."
                    if is_mac
                    else ""
                ),
            ),
        )

    if raw in _JOSE_ENCRYPTION:
        algo, bits, mode, usage = _JOSE_ENCRYPTION[raw]
        return CompositeParts(
            raw_token=raw,
            algorithm=algo or None,
            key_size=bits,
            mode=mode,
            usage_hint=usage,
            grammar="jose_jwe_alg",
            notes=(f"JWE algorithm identifier {raw} per RFC 7518.",),
        )

    # ECDH-ES+A128KW: key agreement combined with a key wrap.
    if "+" in raw:
        left, _, right = raw.partition("+")
        if left in _JOSE_ENCRYPTION and right in _JOSE_ENCRYPTION:
            l_algo, _, _, _ = _JOSE_ENCRYPTION[left]
            r_algo, r_bits, r_mode, _ = _JOSE_ENCRYPTION[right]
            return CompositeParts(
                raw_token=raw,
                algorithm=l_algo or None,
                mode=r_mode,
                usage_hint=CryptoUsage.KEY_ESTABLISHMENT,
                grammar="jose_jwe_composite",
                notes=(
                    f"Key agreement {left} combined with key wrapping {right}"
                    f"{f' ({r_algo}-{r_bits})' if r_bits else ''}.",
                ),
            )

    # ---- Truncated SHA-2 variants: SHA-512/256 ------------------------------
    # These contain "/" but are single digests, not transformations. Checked first,
    # or the transformation rule truncates the algorithm to "SHA-512" and records
    # "256" as a cipher mode -- both wrong, and the second is fabricated.
    m = _RE_SHA_TRUNCATED.match(raw)
    if m:
        return CompositeParts(
            raw_token=raw,
            algorithm=f"SHA-{m.group('outer')}/{m.group('inner')}",
            usage_hint=CryptoUsage.HASHING,
            grammar="digest_truncated",
            notes=(
                "SHA-2 truncated variant. The '/' separates output length from the"
                " underlying construction; it is not a cipher transformation.",
            ),
        )

    # ---- JCA cipher transformation: algorithm/mode/padding -------------------
    # Only when the first segment is not itself a composite naming a signature. A
    # bare `"/" in raw` test forced tokens like `SHA256withRSA/PSS` (a BouncyCastle
    # signature) into this production, leaving algorithm="SHA256withRSA" undecomposed
    # and "PSS" recorded as a cipher mode.
    if "/" in raw:
        head, _, tail = raw.partition("/")
        head_parts = parse_composite(head) if head else CompositeParts(raw_token="")

        # `HmacSHA512/224` is a MAC over a truncated digest. The whole token is the
        # digest spelling, so it is re-parsed rather than split at the slash.
        if head_parts.grammar == "jca_mac":
            ctor_match = _RE_JCA_MAC.match(raw)
            if ctor_match:
                return CompositeParts(
                    raw_token=raw,
                    algorithm="HMAC",
                    hash_algorithm=_normalise_digest_token(ctor_match.group("digest")),
                    usage_hint=CryptoUsage.MAC,
                    grammar="jca_mac",
                    notes=(
                        "Keyed construction over a truncated digest. The slash belongs"
                        " to the digest name, not to a cipher transformation.",
                    ),
                )

        if head_parts.usage_hint is CryptoUsage.SIGNATURE:
            # A signature with a provider-specific encoding suffix. The suffix is a
            # signature encoding, not a mode, so it is recorded as the variant.
            return CompositeParts(
                raw_token=raw,
                algorithm=head_parts.algorithm,
                hash_algorithm=head_parts.hash_algorithm,
                mgf=head_parts.mgf,
                padding=head_parts.padding or (tail or None),
                usage_hint=CryptoUsage.SIGNATURE,
                grammar="jca_signature_encoded",
                notes=(
                    f"Signature token with encoding suffix {tail!r}. The suffix is a"
                    " signature encoding rather than a cipher mode.",
                ),
            )
        return _parse_transformation(raw)

    # ---- JCA KDF: PBKDF2WithHmacSHA256 ---------------------------------------
    m = _RE_JCA_KDF.match(raw)
    if m:
        prf = m.group("prf")
        inner = parse_composite(prf)
        return CompositeParts(
            raw_token=raw,
            algorithm=m.group("kdf"),
            hash_algorithm=inner.hash_algorithm
            or (_normalise_digest_token(prf) if inner.grammar == "unparsed" else None),
            usage_hint=CryptoUsage.KDF,
            grammar="jca_kdf",
            notes=(
                f"Password-based KDF {m.group('kdf')} using {prf} as its PRF. The "
                f"outer KDF is reported as the algorithm because that is what "
                f"determines the construction.",
            ),
        )

    # ---- Poly1305, a whole primitive name -----------------------------------
    m = _RE_POLY1305.match(raw)
    if m:
        return CompositeParts(
            raw_token=raw,
            algorithm="Poly1305",
            padding=m.group("cipher"),
            usage_hint=CryptoUsage.MAC,
            grammar="poly1305",
            notes=(
                "Poly1305 is a one-time authenticator, not a construction over a"
                " separate digest.",
            ),
        )

    # ---- JCA MAC: HmacSHA256 -------------------------------------------------
    m = _RE_JCA_MAC.match(raw)
    if m:
        ctor = m.group("ctor").rstrip("-_")
        digest = m.group("digest")
        return CompositeParts(
            raw_token=raw,
            algorithm="HMAC" if ctor.lower().startswith("hmac") else ctor,
            hash_algorithm=_normalise_digest_token(digest),
            usage_hint=CryptoUsage.MAC,
            grammar="jca_mac",
            notes=(
                f"Keyed construction {ctor} over {digest}. The construction, not the "
                f"inner digest, determines the security properties.",
            ),
        )

    # ---- OpenSSL / OID signature forms --------------------------------------
    for pattern, grammar in (
        (_RE_OPENSSL_SIG, "openssl_signature"),
        (_RE_OID_STYLE_SIG, "oid_signature"),
    ):
        m = pattern.match(raw)
        if m:
            algo = m.group("algo").upper()
            return CompositeParts(
                raw_token=raw,
                algorithm="ECDSA" if algo == "EC" else algo,
                hash_algorithm=_normalise_digest_token(m.group("digest")),
                usage_hint=CryptoUsage.SIGNATURE,
                grammar=grammar,
                notes=(
                    f"Signature token naming digest {m.group('digest')} and signing "
                    f"algorithm {algo}. The signing algorithm is the primary "
                    f"algorithm.",
                ),
            )

    m = _RE_ECDSA_WITH.match(raw)
    if m:
        return CompositeParts(
            raw_token=raw,
            algorithm="ECDSA",
            hash_algorithm=_normalise_digest_token(m.group("digest")),
            usage_hint=CryptoUsage.SIGNATURE,
            grammar="ecdsa_with_digest",
        )

    # ---- JCA signature: SHA256withRSA ---------------------------------------
    # Deliberately after the KDF/MAC/OpenSSL forms: "PBKDF2WithHmacSHA256" also
    # contains "With", and the KDF reading is the correct one there.
    m = _RE_JCA_SIGNATURE.match(raw)
    if m:
        digest = m.group("digest")
        algo = m.group("algo")
        mgf = m.group("mgf")
        # The regex is order-blind: it binds left->digest and right->signer. Some
        # providers register the reverse spelling (BouncyCastle has ECDSAWITHSHA1,
        # DSAWITHSHA1), and taking the right half there reports the *digest* as the
        # algorithm -- a verbatim recurrence of the defect this module exists to
        # prevent. So each half is classified by shape before either is trusted.
        digest_is_hash = _is_digest_token(digest)
        algo_is_hash = _is_digest_token(algo)

        if algo_is_hash and not digest_is_hash:
            # Reversed spelling: the signing algorithm is on the left.
            digest, algo = algo, digest
            reversed_note = (
                " Token uses the reversed <signer>with<digest> spelling; the signing"
                " algorithm was taken from the left half."
            )
        elif algo_is_hash and digest_is_hash:
            # Both halves are digests, e.g. an unforeseen spelling. Declining is the
            # honest outcome -- picking one would be a guess about which is the signer.
            return CompositeParts(
                raw_token=raw,
                notes=(
                    f"Both halves of {raw!r} look like digests, so neither can be"
                    " identified as the signing algorithm. Reported unparsed rather"
                    " than guessed.",
                ),
            )
        else:
            reversed_note = ""

        # Reject a spurious split where the signer half does not look like a
        # primitive at all, e.g. an English identifier containing "with".
        if _looks_like_primitive(algo):
            return CompositeParts(
                raw_token=raw,
                algorithm=algo,
                hash_algorithm=(
                    None if digest.upper() == "NONE" else _normalise_digest_token(digest)
                ),
                mgf=mgf,
                padding="PSS" if mgf else None,
                usage_hint=CryptoUsage.SIGNATURE,
                grammar="jca_signature",
                notes=(
                    f"JCA signature token: digest {digest}, signing algorithm {algo}."
                    " The signing algorithm determines the security properties, so it"
                    " is reported as the primary algorithm -- not the digest."
                    + reversed_note,
                ),
            )

    # ---- Cipher with key size in the name: AES-256 --------------------------
    m = _RE_KEYSIZE_SUFFIX.match(raw)
    if m:
        return CompositeParts(
            raw_token=raw,
            algorithm=m.group("algo").upper(),
            key_size=int(m.group("bits")),
            usage_hint=CryptoUsage.ENCRYPTION,
            grammar="cipher_with_keysize",
        )

    # ---- OpenSSL cipher string: aes-256-gcm, des-ede3-cbc ------------------
    if "-" in raw or "_" in raw:
        parts = _parse_openssl_cipher(raw)
        if parts is not None:
            return parts

    # ---- Bare digest spelling: sha3_256, md5 -------------------------------
    m = _RE_SHA_FAMILY.match(raw) or _RE_MD_FAMILY.match(raw)
    if m:
        return CompositeParts(
            raw_token=raw,
            algorithm=_normalise_digest_token(raw),
            usage_hint=CryptoUsage.HASHING,
            grammar="digest",
        )

    return CompositeParts(raw_token=raw)


def _is_digest_token(token: str) -> bool:
    """True when a token is shaped like a message digest name.

    Used to detect a reversed `<signer>with<digest>` spelling. Recognises shape only
    -- SHA/SHA3/SHAKE/MD/RIPEMD families and their spellings -- and makes no claim
    about what any of them mean; that remains the knowledge base's job.
    """
    t = token.strip()
    if not t:
        return False
    return bool(
        _RE_SHA_FAMILY.match(t)
        or _RE_MD_FAMILY.match(t)
        or _RE_SHA_TRUNCATED.match(t)
    )


def _looks_like_primitive(token: str) -> bool:
    """Heuristic guard against splitting an ordinary identifier on "with".

    ``connectWithRetry`` must not be read as a signature token. Real signing
    algorithm names are short and drawn from a small set of shapes, so requiring
    an all-caps/alphanumeric short token rejects camelCase English words without
    needing a list of every algorithm -- which would put cryptographic knowledge
    into the scanner.
    """
    t = token.strip()
    if not t or len(t) > 12:
        return False
    core = t.replace("-", "").replace("_", "")
    if not core.isalnum():
        return False
    # An algorithm token is conventionally uppercase (RSA, DSA, ECDSA) or an
    # uppercase stem with digits (RSASSA). Mixed camelCase indicates prose.
    return core.isupper() or (core[0].isupper() and core[1:].isupper()) or core.isdigit()


def _parse_transformation(raw: str) -> CompositeParts:
    """Parse a JCA transformation string: ``<algorithm>/<mode>/<padding>``.

    Slots are positional and neither mode nor padding is self-identifying, so the
    second slot is checked against the known mode set to avoid mislabelling.
    """
    segments = [s for s in raw.split("/") if s != ""]
    algo_part = segments[0] if segments else raw
    mode = segments[1] if len(segments) > 1 else None
    padding = segments[2] if len(segments) > 2 else None

    # Some tokens embed the key size in the first slot, e.g. "AES_256/GCM/NoPadding".
    key_size = None
    m = _RE_KEYSIZE_SUFFIX.match(algo_part)
    if m:
        algo_part = m.group("algo").upper()
        key_size = int(m.group("bits"))

    notes: tuple[str, ...]
    if mode is not None and mode.upper() not in _CIPHER_MODES:
        # Not a recognised mode. Record it, but do not assert it is a mode.
        notes = (
            f"Second segment {mode!r} is not a recognised cipher mode; recorded as "
            f"observed without asserting its role.",
        )
    else:
        notes = ()

    return CompositeParts(
        raw_token=raw,
        algorithm=algo_part,
        mode=mode,
        padding=padding,
        key_size=key_size,
        usage_hint=CryptoUsage.ENCRYPTION,
        grammar="jca_transformation",
        notes=notes,
    )


def _parse_openssl_cipher(raw: str) -> CompositeParts | None:
    """Parse an OpenSSL-style cipher name such as ``aes-256-gcm``."""
    m = _RE_OPENSSL_CIPHER.match(raw)
    if not m:
        return None

    algo = m.group("algo")
    bits = m.group("bits")
    mode = m.group("mode")
    extra = m.group("extra")

    # "des-ede3-cbc" puts the variant where the bit count would be.
    if bits and not bits.isdigit():
        mode, bits = bits, None

    # chacha20-poly1305: the second segment is an AEAD component, not a mode.
    if algo.lower() == "chacha20" and mode and mode.lower() == "poly1305":
        return CompositeParts(
            raw_token=raw,
            algorithm="ChaCha20",
            mode="Poly1305",
            usage_hint=CryptoUsage.ENCRYPTION,
            grammar="openssl_aead",
            notes=("ChaCha20-Poly1305 AEAD construction.",),
        )

    if mode and mode.lower() not in _OPENSSL_MODES and extra is None:
        # Second segment is not a mode we know; do not assert a role for it.
        return CompositeParts(
            raw_token=raw,
            algorithm=_openssl_algo_token(algo),
            key_size=int(bits) if bits and bits.isdigit() else None,
            usage_hint=CryptoUsage.ENCRYPTION,
            grammar="openssl_cipher_partial",
            notes=(f"Segment {mode!r} not recognised as a cipher mode.",),
        )

    return CompositeParts(
        raw_token=raw,
        algorithm=_openssl_algo_token(algo),
        key_size=int(bits) if bits and bits.isdigit() else None,
        mode=mode.upper() if mode else None,
        padding=extra.upper() if extra else None,
        usage_hint=CryptoUsage.ENCRYPTION,
        grammar="openssl_cipher",
    )


def _openssl_algo_token(algo: str) -> str:
    """Spell an OpenSSL cipher stem the way the knowledge base indexes it.

    `des-ede3` and `des-ede` denote Triple DES, which is a different algorithm from
    single DES with a different classification -- so the distinction must survive
    into the evidence rather than being flattened to "DES".
    """
    lowered = algo.lower()
    if lowered in {"des-ede3", "des3", "des-ede"}:
        return "DESede"
    if lowered == "bf":
        return "Blowfish"
    return algo.upper() if len(algo) <= 4 else algo
