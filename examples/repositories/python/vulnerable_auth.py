"""Quantum-vulnerable and deprecated cryptography. Corpus positive cases.

Every construct here is a real API call, so every one should be detected.
"""

import hashlib
import hmac
import ssl

import jwt
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed25519, rsa, x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


def make_rsa_2048():
    """RSA-2048: key size stated as a literal, so it is determinable."""
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def make_rsa_1024():
    """Below the NIST minimum."""
    return rsa.generate_private_key(public_exponent=65537, key_size=1024)


def make_rsa_4096():
    return rsa.generate_private_key(public_exponent=65537, key_size=4096)


def make_ecdsa_p256():
    """ECDSA on P-256. Key size is implied by the curve, not stated."""
    return ec.generate_private_key(ec.SECP256R1())


def make_ecdsa_p384():
    return ec.generate_private_key(curve=ec.SECP384R1())


def make_ecdh_exchange(private_key, peer_public_key):
    """ECDH key agreement -- harvest-now-decrypt-later exposure."""
    return private_key.exchange(ec.ECDH(), peer_public_key)


def make_dh_group():
    return dh.generate_private_key(generator=2, key_size=2048)


def make_dsa_key():
    """DSA signature generation is withdrawn by FIPS 186-5."""
    return dsa.generate_private_key(key_size=2048)


def make_ed25519():
    return ed25519.Ed25519PrivateKey.generate()


def make_x25519():
    return x25519.X25519PrivateKey.generate()


def md5_digest(data: bytes) -> str:
    """MD5 -- collision-broken."""
    return hashlib.md5(data).hexdigest()


def sha1_digest(data: bytes) -> str:
    """SHA-1 -- collision-broken."""
    return hashlib.sha1(data).hexdigest()


def triple_des_cipher(key: bytes, iv: bytes):
    """3DES -- disallowed for encryption by NIST after 2023."""
    return Cipher(algorithms.TripleDES(key), modes.CBC(iv))


def aes_128_cbc(key: bytes, iv: bytes):
    """AES-128: quantum-impact, and weaker than AES-256 under Grover."""
    return Cipher(algorithms.AES(key), modes.CBC(iv))


def weak_hmac(key: bytes, message: bytes) -> bytes:
    return hmac.new(key, message, digestmod=hashlib.sha1).digest()


def weak_kdf(salt: bytes):
    """PBKDF2 with a low iteration count."""
    from cryptography.hazmat.primitives import hashes

    return PBKDF2HMAC(algorithm=hashes.SHA1(), length=32, salt=salt, iterations=1000)


def sign_rsa_token(payload: dict, private_key) -> str:
    """JWT signed with RS256 -- RSA plus SHA-256."""
    return jwt.encode(payload, private_key, algorithm="RS256")


def sign_ecdsa_token(payload: dict, private_key) -> str:
    return jwt.encode(payload, private_key, algorithm="ES256")


def legacy_tls_context():
    """A TLS context. The negotiated suite is not statically determinable."""
    return ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)
