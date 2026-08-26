"""Comparatively resilient primitives, PQC algorithms, and ambiguous cases.

Grouped in one module because they share a theme: things that should *not* be reported
as urgent, plus things where a property is genuinely undeterminable.
"""

import hashlib
import os

import jwt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

# --------------------------------------------------------------------------
# Resilient: adequate margin under known quantum attacks.
# --------------------------------------------------------------------------


def sha256_digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha384_digest(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def sha512_digest(data: bytes) -> str:
    return hashlib.sha512(data).hexdigest()


def sha3_256_digest(data: bytes) -> str:
    return hashlib.sha3_256(data).hexdigest()


def sha3_512_digest(data: bytes) -> str:
    return hashlib.sha3_512(data).hexdigest()


def aes_256_gcm(plaintext: bytes) -> bytes:
    """AES-256-GCM. Key length is determinable from the generated key length."""
    key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    return AESGCM(key).encrypt(nonce, plaintext, None)


def chacha20_poly1305(plaintext: bytes) -> bytes:
    key = ChaCha20Poly1305.generate_key()
    nonce = os.urandom(12)
    return ChaCha20Poly1305(key).encrypt(nonce, plaintext, None)


def strong_kdf(password: bytes, salt: bytes) -> bytes:
    """PBKDF2 with a high iteration count."""
    return hashlib.pbkdf2_hmac("sha256", password, salt, 600_000)


# --------------------------------------------------------------------------
# Post-quantum. Called through a hypothetical binding so the corpus exercises
# PQC token recognition without depending on a specific library being installed.
# --------------------------------------------------------------------------


def pqc_key_encapsulation():
    """ML-KEM-768 key encapsulation (NIST FIPS 203)."""
    import pqcrypto

    return pqcrypto.generate_keypair("ML-KEM-768")


def pqc_signature():
    """ML-DSA-65 signature (NIST FIPS 204)."""
    import pqcrypto

    return pqcrypto.generate_keypair("ML-DSA-65")


def pqc_hash_based_signature():
    """SLH-DSA hash-based signature (NIST FIPS 205)."""
    import pqcrypto

    return pqcrypto.generate_keypair("SLH-DSA-SHA2-128s")


def hybrid_key_exchange():
    """Hybrid X25519 + ML-KEM, the transitional TLS approach."""
    import pqcrypto

    return pqcrypto.generate_keypair("X25519MLKEM768")


# --------------------------------------------------------------------------
# Ambiguous: real cryptographic usage where a property cannot be determined
# statically. The scanner must report `unknown`, never a guessed value.
# --------------------------------------------------------------------------

CONFIGURED_KEY_SIZE = int(os.environ.get("RSA_KEY_SIZE", "2048"))


def rsa_key_from_config():
    """Key size comes from the environment. Not statically determinable."""
    from cryptography.hazmat.primitives.asymmetric import rsa

    return rsa.generate_private_key(public_exponent=65537, key_size=CONFIGURED_KEY_SIZE)


def hash_from_variable(algorithm_name: str, data: bytes) -> str:
    """Algorithm selected at runtime. The scanner cannot know which."""
    return hashlib.new(algorithm_name, data).hexdigest()


def jwt_with_dynamic_algorithm(payload: dict, key: str, alg: str) -> str:
    """JWT signed with an algorithm chosen at runtime."""
    return jwt.encode(payload, key, algorithm=alg)


def jwt_with_algorithm_list(token: str, key: str) -> dict:
    """Verification accepting several algorithms."""
    return jwt.decode(token, key, algorithms=["RS256", "ES256"])
