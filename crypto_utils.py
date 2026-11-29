"""All cryptography goes through trusted libraries (argon2-cffi, cryptography).
Nothing here implements an algorithm from scratch."""
import os
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHashError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

# NOTE: the labels below (b"securedocs:...") are internal cryptographic domain-separation labels.
# Do NOT rename them: they are part of the key/ciphertext format, and changing them makes
# existing encrypted data undecryptable. The product name shown to users is APP_NAME in app.py.
_ph = PasswordHasher()                       # Argon2id with library defaults
DUMMY_HASH = _ph.hash("timing-equalisation") # used when the username doesn't exist
_AAD = b"securedocs:user-private-key:v1"     # binds ciphertext to its purpose

_RAW = dict(encoding=serialization.Encoding.Raw)

# ---- 1. Authentication: password hashing -------------------------------
def hash_password(password: str) -> str:
    return _ph.hash(password)

def verify_password(stored_hash: str, password: str) -> bool:
    try:
        return _ph.verify(stored_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False

# ---- 2. Key management: per-user X25519 key pair -----------------------
def _derive_kek(password: str, salt: bytes) -> bytes:
    """Key-encryption-key derived from the password with a SEPARATE salt, so the
    stored auth hash can never be used to unlock the private key."""
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password.encode())

def generate_user_keys(password: str):
    """Returns (public_key, kek_salt, wrapped_private_key) ready for the DB."""
    priv = X25519PrivateKey.generate()
    priv_raw = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption())
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw)
    salt, nonce = os.urandom(16), os.urandom(12)
    wrapped = nonce + AESGCM(_derive_kek(password, salt)).encrypt(nonce, priv_raw, _AAD)
    return pub_raw, salt, wrapped

def unlock_private_key(password: str, salt: bytes, wrapped: bytes) -> X25519PrivateKey:
    """Needs the correct password; raises InvalidTag otherwise. Used from Step 2."""
    raw = AESGCM(_derive_kek(password, salt)).decrypt(wrapped[:12], wrapped[12:], _AAD)
    return X25519PrivateKey.from_private_bytes(raw)


# ---- 3. Envelope encryption: wrapping a document key for a user --------
# Hybrid scheme (ECIES-style): ephemeral X25519 key agreement -> HKDF -> AES-GCM.
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

def _pub_raw(pub) -> bytes:
    return pub.public_bytes(encoding=serialization.Encoding.Raw,
                            format=serialization.PublicFormat.Raw)

def _wrap_key_material(shared: bytes, eph_pub: bytes, recipient_pub: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"securedocs:dek-wrap:v1" + eph_pub + recipient_pub).derive(shared)

def new_dek() -> bytes:
    return AESGCM.generate_key(bit_length=256)

def wrap_key(recipient_pub: bytes, dek: bytes, aad: bytes) -> bytes:
    """Encrypt `dek` so only the holder of the matching private key can open it."""
    eph = X25519PrivateKey.generate()
    eph_pub = _pub_raw(eph.public_key())
    shared = eph.exchange(X25519PublicKey.from_public_bytes(recipient_pub))
    kek = _wrap_key_material(shared, eph_pub, recipient_pub)
    nonce = os.urandom(12)
    return eph_pub + nonce + AESGCM(kek).encrypt(nonce, dek, aad)

def unwrap_key(private_key: X25519PrivateKey, blob: bytes, aad: bytes) -> bytes:
    eph_pub, nonce, ct = blob[:32], blob[32:44], blob[44:]
    shared = private_key.exchange(X25519PublicKey.from_public_bytes(eph_pub))
    kek = _wrap_key_material(shared, eph_pub, _pub_raw(private_key.public_key()))
    return AESGCM(kek).decrypt(nonce, ct, aad)
