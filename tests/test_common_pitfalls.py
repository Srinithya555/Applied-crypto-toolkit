import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto_toolkit.common_pitfalls import (
    demonstrate_ecb_pattern_leakage, demonstrate_gcm_nonce_reuse_catastrophe,
    demonstrate_weak_randomness,
)


class TestEcbPatternLeakage:
    def test_identical_plaintext_blocks_produce_identical_ciphertext_blocks(self):
        """This is the core claim of the ECB demo — must actually be true,
        not just asserted in a docstring."""
        result = demonstrate_ecb_pattern_leakage()
        assert result["identical_plaintext_produces_identical_ciphertext"] is True

    def test_different_plaintext_block_produces_different_ciphertext_block(self):
        result = demonstrate_ecb_pattern_leakage()
        # The 4th block (different plaintext) must NOT match the first 3
        assert result["ciphertext_blocks"][3] != result["ciphertext_blocks"][0]


class TestGcmNonceReuse:
    def test_xor_relationship_holds(self):
        """The core mathematical claim of the nonce-reuse demo: XOR-ing
        two ciphertexts encrypted under the same reused nonce equals the
        XOR of the two plaintexts. If this is False, the demo is lying."""
        result = demonstrate_gcm_nonce_reuse_catastrophe()
        assert result["xor_of_ciphertexts_equals_xor_of_plaintexts"] is True


class TestWeakRandomness:
    def test_demo_runs_without_error_and_returns_expected_shape(self):
        result = demonstrate_weak_randomness()
        assert result["random_module_is_cryptographically_secure"] is False
        assert result["secrets_module_is_cryptographically_secure"] is True
        assert isinstance(result["example_random_output"], int)
        assert isinstance(result["example_secrets_output"], int)
