"""Algorithm names everywhere, cryptographic usage nowhere.

This module is the corpus control. It mentions RSA, ECDSA, AES, MD5, SHA-1, DES and
several PQC algorithms in comments, docstrings, variable names, string constants,
class names, function names, type annotations and log messages -- **without a single
cryptographic API call**.

A scanner that reports any finding in this file is producing false positives, however
well it performs elsewhere. This is why ECDAT parses syntax trees and matches call
expressions rather than searching text: a comment is not a node any rule can match.

EXPECTED FINDINGS: zero.
"""

from dataclasses import dataclass
from enum import Enum

# ---------------------------------------------------------------------------
# Comments mentioning real algorithms. None of this is executable.
# ---------------------------------------------------------------------------
# TODO: migrate away from RSA-2048 before the PQC deadline.
# We used to call hashlib.md5() here but removed it in v2.1.
# NOTE: ECDSA P-256 signatures were replaced by Ed25519 in the mobile client.
# The legacy gateway still negotiates AES/CBC/PKCS5Padding -- ticket CRYPTO-1189.
# Consider ML-KEM for the key exchange once the library ships.
# hashlib.sha1(payload).hexdigest()   <-- commented-out call, must not be detected
# cipher = Cipher(algorithms.TripleDES(key), modes.CBC(iv))

MIGRATION_TICKET = "CRYPTO-1234: replace SHA256withRSA in the token service"
"""A string constant naming a composite algorithm. Not a call site."""

SUPPORTED_ALGORITHM_NAMES = [
    "RSA",
    "ECDSA",
    "ECDH",
    "AES-256-GCM",
    "SHA256withRSA",
    "ML-KEM-768",
    "ML-DSA-65",
]
"""Documentation data. These are labels in a list, not cryptographic operations."""

ERROR_TEMPLATE = "Unsupported algorithm {alg}; expected one of RS256, ES256, EdDSA"

DEPRECATION_NOTICE = """
The following algorithms are deprecated in this service:
  * MD5    - removed in 1.4
  * SHA-1  - removed in 1.6
  * DES    - never supported
  * 3DES   - removed in 2.0
Use SHA-256 or SHA-3 instead.
"""


class AlgorithmLabel(str, Enum):
    """An enum of *names*. Declaring a label is not using an algorithm."""

    RSA = "RSA"
    ECDSA = "ECDSA"
    AES = "AES"
    MD5 = "MD5"
    SHA1 = "SHA-1"
    ML_KEM = "ML-KEM"


@dataclass
class CryptoPolicy:
    """Configuration describing a policy. No cryptography is performed."""

    allowed_signature_algorithm: str = "ES256"
    forbidden_hash_algorithms: tuple[str, ...] = ("MD5", "SHA-1")
    minimum_rsa_key_size: int = 3072
    preferred_aes_mode: str = "GCM"


# Variable and function names that read like crypto but perform none of it.
rsa_migration_owner = "platform-security"
ecdsa_rollout_percentage = 45
aes_config_path = "/etc/app/aes.conf"
md5_legacy_flag = False
sha256_column_name = "content_sha256"
des_regional_code = "DES-EU-01"


def describe_rsa_policy(policy: CryptoPolicy) -> str:
    """Formats a policy for display. Contains the word RSA; does no cryptography."""
    return f"RSA keys must be at least {policy.minimum_rsa_key_size} bits"


def validate_algorithm_name(name: str) -> bool:
    """String comparison against a list of names. Not a cryptographic operation."""
    return name in SUPPORTED_ALGORITHM_NAMES


def log_sha256_mismatch(expected: str, actual: str) -> str:
    """Reports a mismatch. The digests were computed elsewhere."""
    return f"sha256 mismatch: expected {expected}, got {actual}"


class Sha256Cache:
    """A cache keyed by digests computed elsewhere. Computes nothing itself."""

    def __init__(self) -> None:
        self._by_sha256: dict[str, bytes] = {}

    def get(self, sha256: str) -> bytes | None:
        return self._by_sha256.get(sha256)

    def put(self, sha256: str, value: bytes) -> None:
        self._by_sha256[sha256] = value


class EcdsaKeyMetadata:
    """Metadata *about* a key. Holds no key material and performs no operations."""

    def __init__(self, curve_name: str = "P-256", created_by: str = "") -> None:
        self.curve_name = curve_name
        self.created_by = created_by

    def summary(self) -> str:
        return f"ECDSA key on {self.curve_name}"


def generate_report() -> str:
    """Deliberately named 'generate' to check that the name alone is not a trigger."""
    return "no cryptography was performed in the making of this report"


def sign_off(approver: str) -> str:
    """Named 'sign_off'. Contains the substring 'sign' and signs nothing."""
    return f"approved by {approver}"


def verify_invoice_total(expected: int, actual: int) -> bool:
    """Named 'verify'. Verifies arithmetic, not signatures."""
    return expected == actual


def connect_with_retry(attempts: int = 3) -> bool:
    """Contains 'with' between two words -- must not parse as a composite token."""
    return attempts > 0


def deal_with_encryption_policy(policy: CryptoPolicy) -> str:
    """Another 'X with Y' identifier, and the word encryption. Still not a call."""
    return policy.preferred_aes_mode
