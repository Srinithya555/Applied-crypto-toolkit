import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto_toolkit.asymmetric_encryption import (
    generate_rsa_keypair, encrypt_with_public_key, decrypt_with_private_key,
    sign_message, verify_signature, serialize_public_key, serialize_private_key,
)

# Use a small key size in tests for speed — 3072/4096 is right for production,
# but generating one per test would make the suite slow for no real benefit
# to what's being tested (the logic, not RSA's actual security margin).
TEST_KEY_SIZE = 2048


class TestRSAEncryption:
    def test_encrypt_decrypt_round_trip(self):
        priv, pub = generate_rsa_keypair(TEST_KEY_SIZE)
        message = b"confidential message"
        ciphertext = encrypt_with_public_key(message, pub)
        assert decrypt_with_private_key(ciphertext, priv) == message

    def test_wrong_private_key_cannot_decrypt(self):
        priv1, pub1 = generate_rsa_keypair(TEST_KEY_SIZE)
        priv2, _ = generate_rsa_keypair(TEST_KEY_SIZE)
        ciphertext = encrypt_with_public_key(b"secret", pub1)
        try:
            decrypt_with_private_key(ciphertext, priv2)
            assert False, "expected decryption to fail with the wrong private key"
        except ValueError:
            pass

    def test_different_encryptions_of_same_message_differ(self):
        """OAEP padding includes randomness, so encrypting the same message
        twice must NOT produce identical ciphertext (unlike naive RSA)."""
        _, pub = generate_rsa_keypair(TEST_KEY_SIZE)
        c1 = encrypt_with_public_key(b"same message", pub)
        c2 = encrypt_with_public_key(b"same message", pub)
        assert c1 != c2


class TestRSASignatures:
    def test_valid_signature_verifies(self):
        priv, pub = generate_rsa_keypair(TEST_KEY_SIZE)
        message = b"this is from alice"
        signature = sign_message(message, priv)
        assert verify_signature(message, signature, pub) is True

    def test_tampered_message_fails_verification(self):
        priv, pub = generate_rsa_keypair(TEST_KEY_SIZE)
        signature = sign_message(b"original message", priv)
        assert verify_signature(b"tampered message", signature, pub) is False

    def test_signature_from_wrong_key_fails_verification(self):
        priv1, _ = generate_rsa_keypair(TEST_KEY_SIZE)
        _, pub2 = generate_rsa_keypair(TEST_KEY_SIZE)
        message = b"message"
        signature = sign_message(message, priv1)
        assert verify_signature(message, signature, pub2) is False

    def test_verify_returns_bool_not_raises_for_bad_signature(self):
        """API design check: callers shouldn't need try/except for the
        common 'is this signature valid' case."""
        _, pub = generate_rsa_keypair(TEST_KEY_SIZE)
        result = verify_signature(b"message", b"not-a-real-signature", pub)
        assert result is False


class TestSerialization:
    def test_public_key_serializes_to_valid_pem(self):
        _, pub = generate_rsa_keypair(TEST_KEY_SIZE)
        pem = serialize_public_key(pub)
        assert pem.startswith(b"-----BEGIN PUBLIC KEY-----")

    def test_private_key_with_password_is_encrypted(self):
        priv, _ = generate_rsa_keypair(TEST_KEY_SIZE)
        pem = serialize_private_key(priv, password=b"test-password")
        assert b"ENCRYPTED" in pem

    def test_private_key_without_password_is_not_encrypted(self):
        priv, _ = generate_rsa_keypair(TEST_KEY_SIZE)
        pem = serialize_private_key(priv)
        assert b"ENCRYPTED" not in pem
