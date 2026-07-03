import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto_toolkit.key_management import KeyRing


class TestKeyRing:
    def test_generate_new_key_becomes_current(self):
        ring = KeyRing()
        kid = ring.generate_new_key()
        current_id, _ = ring.get_current_key()
        assert current_id == kid

    def test_get_current_key_before_any_generation_raises(self):
        ring = KeyRing()
        try:
            ring.get_current_key()
            assert False, "expected RuntimeError"
        except RuntimeError:
            pass

    def test_rotate_changes_current_key(self):
        ring = KeyRing()
        kid1 = ring.generate_new_key()
        kid2 = ring.rotate()
        current_id, _ = ring.get_current_key()
        assert current_id == kid2
        assert kid1 != kid2

    def test_old_key_remains_retrievable_after_rotation(self):
        """Critical property: rotating must NOT make old keys inaccessible,
        or data encrypted under them becomes permanently unreadable."""
        ring = KeyRing()
        kid1 = ring.generate_new_key()
        old_key = ring.get_key(kid1)
        ring.rotate()
        assert ring.get_key(kid1) == old_key

    def test_unknown_key_id_raises_keyerror(self):
        ring = KeyRing()
        try:
            ring.get_key("nonexistent-key-id")
            assert False, "expected KeyError"
        except KeyError:
            pass

    def test_retire_key_removes_from_active_list_but_not_from_storage(self):
        ring = KeyRing()
        kid1 = ring.generate_new_key()
        ring.rotate()
        ring.retire_key(kid1)
        assert kid1 not in ring.active_key_ids()
        assert ring.get_key(kid1) is not None  # still retrievable for old data

    def test_generated_keys_are_actually_different(self):
        ring = KeyRing()
        kid1 = ring.generate_new_key()
        kid2 = ring.generate_new_key()
        assert ring.get_key(kid1) != ring.get_key(kid2)

    def test_key_length_respected(self):
        ring = KeyRing()
        kid = ring.generate_new_key(key_length=16)
        assert len(ring.get_key(kid)) == 16
