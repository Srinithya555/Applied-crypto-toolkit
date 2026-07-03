"""
Symmetric encryption using AES-256-GCM — an AEAD (Authenticated
Encryption with Associated Data) mode, chosen specifically because it
provides BOTH confidentiality and integrity in one primitive. Plain
AES-CBC (encryption only, no authentication) lets an attacker flip bits
in the ciphertext and have them silently corrupt the plaintext in a
predictable way, with no error raised — a real, exploited class of
vulnerability (padding oracle attacks). GCM's authentication tag makes
any tampering detectable and causes decryption to fail loudly instead.

Key derivation uses scrypt (same primitive as hashing.py, different
purpose: deriving an encryption key from a password rather than storing
a verifier for it) when starting from a password rather than a raw key.
"""
import hashlib
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_LENGTH = 12  # 96 bits — the standard, recommended nonce size for GCM
KEY_LENGTH = 32     # 256-bit key


def generate_key() -> bytes:
    """Generates a random 256-bit key directly (when not deriving from a password)."""
    return os.urandom(KEY_LENGTH)


def derive_key_from_password(password: str, salt: bytes = None) -> tuple:
    """Returns (key, salt) — generates a random salt if none is given."""
    if salt is None:
        salt = os.urandom(16)
    key = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=KEY_LENGTH)
    return key, salt


def encrypt(plaintext: bytes, key: bytes, associated_data: bytes = None) -> dict:
    """
    Returns a dict with nonce + ciphertext (which includes the auth tag,
    appended by AESGCM automatically). The nonce MUST be unique per
    encryption under the same key — see common_pitfalls.py for what goes
    catastrophically wrong if a nonce is ever reused with GCM. Generating
    it fresh with os.urandom for every call is what guarantees this in
    practice (for a given key, the odds of a 96-bit random nonce ever
    colliding are astronomically small across any realistic message volume).
    """
    aesgcm = AESGCM(key)
    nonce = os.urandom(NONCE_LENGTH)
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data)
    return {"nonce": nonce, "ciphertext": ciphertext}


def decrypt(nonce: bytes, ciphertext: bytes, key: bytes, associated_data: bytes = None) -> bytes:
    """
    Raises cryptography.exceptions.InvalidTag if the ciphertext (or
    associated_data) was tampered with, or if the wrong key is used. This
    is GCM's authentication working as intended — a failed decryption is
    the correct, safe outcome for tampered input, not a bug to work around.
    """
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, associated_data)


# ---------------------------------------------------------------------------
# ANTI-PATTERN — kept here deliberately for the pitfalls demo.
# ---------------------------------------------------------------------------

def _INSECURE_encrypt_ecb(plaintext: bytes, key: bytes) -> bytes:
    """
    DO NOT USE. ECB (Electronic Codebook) mode encrypts each block
    independently with no chaining — identical plaintext blocks ALWAYS
    produce identical ciphertext blocks. This leaks structural
    information about the plaintext even without breaking the cipher
    itself (the classic demonstration: encrypt an image in ECB mode and
    the outline is still visible in the ciphertext — see
    common_pitfalls.py's demo for a text-based version of this same idea).
    """
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives import padding

    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()

    cipher = Cipher(algorithms.AES(key), modes.ECB())
    encryptor = cipher.encryptor()
    return encryptor.update(padded) + encryptor.finalize()
