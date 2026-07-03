import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cryptography.exceptions import InvalidTag
from crypto_toolkit.symmetric_encryption import generate_key, derive_key_from_password, encrypt, decrypt


class TestSymmetricEncryption:
    def test_encrypt_decrypt_round_trip(self):
        key = generate_key()
        plaintext = b"a secret message"
        result = encrypt(plaintext, key)
        assert decrypt(result["nonce"], result["ciphertext"], key) == plaintext

    def test_tampered_ciphertext_rejected(self):
        key = generate_key()
        result = encrypt(b"secret", key)
        tampered = bytearray(result["ciphertext"])
        tampered[0] ^= 0xFF
        try:
            decrypt(result["nonce"], bytes(tampered), key)
            assert False, "expected InvalidTag for tampered ciphertext"
        except InvalidTag:
            pass

    def test_wrong_key_rejected(self):
        key = generate_key()
        wrong_key = generate_key()
        result = encrypt(b"secret", key)
        try:
            decrypt(result["nonce"], result["ciphertext"], wrong_key)
            assert False, "expected InvalidTag for wrong key"
        except InvalidTag:
            pass

    def test_different_plaintexts_produce_different_ciphertexts(self):
        key = generate_key()
        r1 = encrypt(b"message one", key)
        r2 = encrypt(b"message two", key)
        assert r1["ciphertext"] != r2["ciphertext"]

    def test_same_plaintext_produces_different_ciphertext_each_time(self):
        """Random nonce per call means even identical plaintexts must differ."""
        key = generate_key()
        r1 = encrypt(b"same message", key)
        r2 = encrypt(b"same message", key)
        assert r1["ciphertext"] != r2["ciphertext"]
        assert r1["nonce"] != r2["nonce"]

    def test_associated_data_must_match_to_decrypt(self):
        key = generate_key()
        result = encrypt(b"secret", key, associated_data=b"context-A")
        try:
            decrypt(result["nonce"], result["ciphertext"], key, associated_data=b"context-B")
            assert False, "expected InvalidTag when associated_data doesn't match"
        except InvalidTag:
            pass

    def test_associated_data_matching_succeeds(self):
        key = generate_key()
        result = encrypt(b"secret", key, associated_data=b"context-A")
        assert decrypt(result["nonce"], result["ciphertext"], key, associated_data=b"context-A") == b"secret"


class TestPasswordDerivedKeys:
    def test_same_password_and_salt_derive_same_key(self):
        key1, salt = derive_key_from_password("my-passphrase")
        key2, _ = derive_key_from_password("my-passphrase", salt=salt)
        assert key1 == key2

    def test_different_salt_derives_different_key(self):
        key1, _ = derive_key_from_password("my-passphrase")
        key2, _ = derive_key_from_password("my-passphrase")  # different random salt each call
        assert key1 != key2

    def test_derived_key_works_for_encryption(self):
        key, salt = derive_key_from_password("my-passphrase")
        result = encrypt(b"test message", key)
        recovered_key, _ = derive_key_from_password("my-passphrase", salt=salt)
        assert decrypt(result["nonce"], result["ciphertext"], recovered_key) == b"test message"
