"""
Run: python scripts/demo_all.py
Runs through every module in this toolkit with real output — hashing,
symmetric/asymmetric encryption, key rotation, and the pitfalls demos.
"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto_toolkit.hashing import hash_password, verify_password
from crypto_toolkit.symmetric_encryption import generate_key, encrypt, decrypt
from crypto_toolkit.asymmetric_encryption import generate_rsa_keypair, encrypt_with_public_key, decrypt_with_private_key, sign_message, verify_signature
from crypto_toolkit.key_management import KeyRing
from crypto_toolkit.common_pitfalls import (
    demonstrate_ecb_pattern_leakage, demonstrate_gcm_nonce_reuse_catastrophe, demonstrate_weak_randomness,
)


def section(title):
    print(f"\n{'=' * 70}\n{title}\n{'=' * 70}")


def main():
    section("1. Password hashing (scrypt)")
    h = hash_password("correct horse battery staple")
    print(f"Hash: {h}")
    print(f"Correct password verifies: {verify_password('correct horse battery staple', h)}")
    print(f"Wrong password rejected: {not verify_password('wrong password', h)}")

    section("2. Symmetric encryption (AES-256-GCM)")
    key = generate_key()
    result = encrypt(b"This is a confidential message", key)
    print(f"Nonce: {result['nonce'].hex()}")
    print(f"Ciphertext: {result['ciphertext'].hex()[:60]}...")
    decrypted = decrypt(result["nonce"], result["ciphertext"], key)
    print(f"Decrypted: {decrypted}")

    section("3. Asymmetric encryption + signatures (RSA)")
    priv, pub = generate_rsa_keypair(2048)
    ciphertext = encrypt_with_public_key(b"only the recipient can read this", pub)
    print(f"Encrypted (recipient's public key): {ciphertext.hex()[:60]}...")
    print(f"Decrypted (recipient's private key): {decrypt_with_private_key(ciphertext, priv)}")

    signature = sign_message(b"This message is really from me", priv)
    print(f"Signature valid: {verify_signature(b'This message is really from me', signature, pub)}")
    print(f"Tampered message fails: {not verify_signature(b'This message was changed', signature, pub)}")

    section("4. Key rotation")
    ring = KeyRing()
    kid1 = ring.generate_new_key()
    print(f"Initial key: {kid1}")
    kid2 = ring.rotate()
    print(f"After rotation, current key: {kid2}")
    print(f"Old key {kid1} still retrievable: {ring.get_key(kid1) is not None}")

    section("5. Common pitfalls — actual proof, not just claims")
    ecb_result = demonstrate_ecb_pattern_leakage()
    print(f"ECB mode: identical plaintext blocks -> identical ciphertext blocks: "
          f"{ecb_result['identical_plaintext_produces_identical_ciphertext']}")

    gcm_result = demonstrate_gcm_nonce_reuse_catastrophe()
    print(f"GCM nonce reuse: XOR(ciphertexts) == XOR(plaintexts): "
          f"{gcm_result['xor_of_ciphertexts_equals_xor_of_plaintexts']} "
          f"(this means both plaintexts are recoverable without the key!)")

    rand_result = demonstrate_weak_randomness()
    print(f"random module output: {rand_result['example_random_output']} (NOT cryptographically secure)")
    print(f"secrets module output: {rand_result['example_secrets_output']} (cryptographically secure)")


if __name__ == "__main__":
    main()
