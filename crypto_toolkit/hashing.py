"""
Password hashing done correctly, plus explicit demonstrations of why the
naive approach is broken — both are here on purpose, because
understanding WHY a fast hash is wrong for passwords is more valuable
than just knowing "use scrypt."

Uses `hashlib.scrypt` (built into the Python standard library since 3.6,
no external dependency) rather than bcrypt/argon2 — this is a legitimate,
NIST-recognized choice, not a compromise; argon2id is the current
general recommendation where available, scrypt is a well-established
alternative with the same core property (memory-hard, deliberately slow).
"""
import hashlib
import hmac
import secrets

# Parameters chosen to take roughly 100-200ms on typical hardware as of
# this writing — deliberately slow. These are NOT "the right numbers
# forever": scrypt cost parameters should be re-tuned periodically as
# hardware gets faster, the same way bcrypt's cost factor needs bumping
# over the years. Hardcoding them here for a demo; a production system
# should make these configurable and periodically re-benchmark them.
SCRYPT_N = 2 ** 14   # CPU/memory cost factor
SCRYPT_R = 8          # block size
SCRYPT_P = 1          # parallelization factor
SALT_LENGTH = 16
KEY_LENGTH = 32


def hash_password(password: str) -> str:
    """Returns a self-contained string encoding algorithm params + salt + hash."""
    salt = secrets.token_bytes(SALT_LENGTH)
    derived = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=KEY_LENGTH,
    )
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${derived.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """
    Constant-time comparison is essential here: comparing hashes with `==`
    short-circuits on the first mismatched byte, meaning comparison time
    subtly leaks how many leading bytes matched — a real, exploitable
    timing side-channel over enough attempts. `hmac.compare_digest` is
    specifically designed to take the same amount of time regardless of
    where (or whether) the inputs differ.
    """
    try:
        algo, n, r, p, salt_hex, hash_hex = stored_hash.split("$")
        if algo != "scrypt":
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
    except (ValueError, AttributeError):
        return False

    derived = hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=int(n), r=int(r), p=int(p), dklen=len(expected),
    )
    return hmac.compare_digest(derived, expected)


# ---------------------------------------------------------------------------
# ANTI-PATTERNS BELOW — kept here deliberately, clearly labeled, for the
# demo script to show WHY these are broken, not as something to ever use.
# ---------------------------------------------------------------------------

def _INSECURE_hash_password_md5_no_salt(password: str) -> str:
    """
    DO NOT USE. Demonstrates two compounding mistakes:
    1. No salt: identical passwords produce identical hashes, so a
       precomputed rainbow table (or just noticing two users share a
       hash) breaks this instantly.
    2. MD5 is a fast, general-purpose hash — designed for speed, which is
       the OPPOSITE of what you want for password hashing. An attacker
       with a leaked hash database can test billions of guesses per
       second on modern GPU hardware.
    """
    return hashlib.md5(password.encode()).hexdigest()


def _insecure_compare_not_constant_time(a: str, b: str) -> bool:
    """DO NOT USE for secret comparison. Plain == leaks timing information."""
    return a == b
