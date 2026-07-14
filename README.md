# Applied Cryptography Toolkit

Correct implementations of password hashing, symmetric/asymmetric
encryption, digital signatures, and key rotation — paired with working
demonstrations of the mistakes that make each one fail, not just
descriptions of them. This ties into the rest of my security engineering
projects — the other ones assume correct crypto as a building block (the
OAuth provider's RS256 JWTs, the RBAC audit log's SHA-256 token hashing);
this one is about the primitives themselves.

## Password hashing

Passwords should never be stored as plain hashes of the password alone,
because a fast, general-purpose hash function (MD5, SHA-256, etc.) lets
an attacker who steals the password database try billions of guesses per
second on modern hardware. The fix is a hash function that's
*deliberately* slow and memory-hungry, so brute-forcing it is expensive
even at scale.

`hashing.py` uses `hashlib.scrypt`, which is built into Python's standard
library — no external `bcrypt` or `argon2` dependency needed. Argon2id is
the current general recommendation where it's available, but scrypt is a
well-established, NIST-recognized alternative with the same core
property: it's memory-hard, meaning an attacker can't just throw more
parallel hardware at it without also needing a lot more RAM per attempt.

Two things matter beyond just picking scrypt:

- **Salting.** Every password gets a random salt before hashing, so two
  users with the same password get completely different stored hashes.
  Without this, an attacker could precompute a table of hashes for common
  passwords once and match it against every account in a leaked
  database.
- **Constant-time comparison.** Verifying a password means comparing the
  freshly-computed hash against the stored one. Using Python's `==`
  operator here is a mistake — it stops comparing as soon as it hits the
  first mismatched byte, meaning the comparison takes slightly longer the
  more of the hash matches. Over enough attempts, that timing difference
  is a real, measurable signal an attacker could use. `hmac.compare_digest`
  is written specifically to take the same amount of time regardless of
  where — or whether — the values differ.

The file also keeps two clearly-labeled, never-to-be-used functions
showing the broken version: hashing with MD5 and no salt. Running both
side by side is what makes the point concrete — identical passwords
produce identical MD5 hashes (so a shared password is instantly visible
in a leaked database), while the scrypt version produces a different
hash every time even for the exact same password.

## Symmetric encryption (AES-256-GCM)

Symmetric encryption uses the same key to encrypt and decrypt, which
makes it fast and appropriate for encrypting large amounts of data (a
file, a database column, a session token). The mode matters a lot more
than people usually think.

This toolkit uses AES-GCM specifically because it's an AEAD mode
(Authenticated Encryption with Associated Data) — it doesn't just hide
the plaintext, it also detects tampering. Plain AES-CBC only provides
confidentiality; it has no way to tell if the ciphertext was modified in
transit, which is exactly what enables padding oracle attacks (a real,
exploited class of vulnerability against systems that used CBC without
separate authentication).

The two things that make GCM safe in practice, both verified with real
tests rather than assumed:

- **A fresh, random nonce for every encryption.** Reusing a nonce with
  the same key is catastrophic for GCM specifically — see the pitfalls
  section below for the actual proof of why.
- **Tampering is rejected, not silently decrypted wrong.** If someone
  flips even one bit in the ciphertext, or the wrong key is used,
  decryption raises `InvalidTag` instead of returning garbage plaintext
  that looks valid. I tested both cases directly.

There's also a password-derived-key path (`derive_key_from_password`),
which uses the same scrypt approach as the password hashing module — same
tool, different purpose: deriving a usable encryption key from a
passphrase rather than storing something to verify a password against
later.

## Asymmetric encryption and digital signatures (RSA)

Asymmetric cryptography uses a key *pair* — a public key anyone can have,
and a private key only the owner holds — and it's easy to mix up which
one does what:

- **Encryption**: the sender encrypts using the *recipient's* public key.
  Only the recipient, holding the matching private key, can decrypt it.
  This answers "can only the intended reader see this."
- **Signing**: the sender signs using their *own* private key. Anyone
  with the sender's public key can verify the signature. This answers
  "did this really come from who it claims to, and has it been altered."

For encryption, this toolkit uses OAEP padding rather than the older
PKCS#1 v1.5 padding scheme — PKCS#1 v1.5 is vulnerable to the
Bleichenbacher padding oracle attack, where an attacker can gradually
decrypt ciphertext by observing how a server responds to malformed
padding. For signatures, it uses PSS padding rather than PKCS#1 v1.5
signing, which is the current standard recommendation for the same
underlying reason: PKCS#1 v1.5 signing has its own, separate set of
weaknesses PSS was designed to avoid.

Verified directly: a message encrypted for one recipient's public key
fails to decrypt with a different private key, a valid signature
verifies correctly, and a signature over a tampered message correctly
fails verification.

## Key rotation

Generating a key is the easy part. The actual operational problem is
rotation: what happens to data that was encrypted (or tokens that were
signed) under the *old* key once you've switched to a new one?

`key_management.py`'s `KeyRing` class models this properly — it keeps a
full history of key versions, not just the current one. Rotating to a
new key doesn't delete the old one; the old key stays retrievable so
anything encrypted or signed under it can still be decrypted or verified.
Retiring a key (meaning you're confident nothing needs it anymore) is a
separate, deliberate action from rotating to begin with. This mirrors how
this actually gets handled in production systems — a JWT signing service
publishing multiple key IDs in its JWKS endpoint during a rotation
window is doing exactly this.

## Common pitfalls — proven, not just described

Anyone can write "don't reuse a nonce" or "don't use MD5 for passwords"
in a README. What actually demonstrates understanding is showing *why*
those things break, with working code:

- **ECB pattern leakage.** ECB mode encrypts each block of plaintext
  completely independently, with no relationship between blocks. That
  means identical plaintext blocks always produce identical ciphertext
  blocks — this is the exact mechanism behind the well-known "encrypt an
  image in ECB and you can still make out the outline" demonstration.
  `demonstrate_ecb_pattern_leakage()` proves this directly: three
  identical 16-byte blocks of plaintext produce three identical blocks of
  ciphertext, verified byte-for-byte, not just asserted.

- **GCM nonce reuse.** This is the single most dangerous mistake you can
  make with AES-GCM. If the same key and nonce are ever used to encrypt
  two different messages, XOR-ing the two ciphertexts together cancels
  out the keystream entirely, leaving exactly the XOR of the two
  plaintexts — and from there, with any predictable structure in either
  message (which real messages almost always have), both plaintexts can
  be recovered without ever knowing the key. `demonstrate_gcm_nonce_reuse_catastrophe()`
  actually reuses a nonce and confirms the XOR relationship holds
  mathematically, not just in theory.

- **Weak randomness.** Python's `random` module is a Mersenne Twister —
  fine for simulations and games, not safe for anything security-related
  (tokens, keys, nonces, password reset codes), because its output is
  predictable if an attacker can observe enough of it. `secrets` (and
  `os.urandom` for raw bytes) use the operating system's cryptographically
  secure random number generator instead. This is documented directly in
  Python's own standard library docs, not a matter of opinion.

- **Timing-unsafe comparison.** Covered honestly below, since the actual
  result was more interesting than I expected going in.

## An honest finding about the timing-attack demo

While building `demonstrate_timing_unsafe_comparison()`, my first version
(32-byte secret, single timing measurement) showed **no reliable
difference** between naive `==` and `hmac.compare_digest` — the timing
signal was smaller than my test machine's own measurement noise. I
increased the secret length to 1000 bytes and switched to taking the
minimum across 5 trials (a standard technique for reducing noise
sensitivity in timing measurement), which revealed a real ~15-20%
difference in one run — but running it repeatedly still produced
**inconsistent results across runs**, occasionally even reversed.

I kept this in, documented honestly, rather than cherry-picking a good
run and presenting it as reliable. This is itself a genuinely useful
thing to understand: real timing-attack research needs thousands to
millions of samples and careful statistics specifically *because* noise
this large is normal, especially on shared or virtualized hardware. The
structural argument (`==` short-circuits on a mismatch, `compare_digest`
deliberately doesn't) is environment-independent and is the actual
takeaway — this demo's specific numbers on any given run aren't proof of
anything on their own.

## Repository layout

```
crypto_toolkit/
  hashing.py                 scrypt-based password hashing + labeled anti-patterns
  symmetric_encryption.py     AES-256-GCM (AEAD) + password-derived keys
  asymmetric_encryption.py    RSA-OAEP encryption, RSA-PSS signatures
  key_management.py            KeyRing: generation, rotation, safe retirement
  common_pitfalls.py            working proof of 4 classic crypto mistakes
scripts/
  demo_all.py                   runs everything with real output
tests/
  test_hashing.py
  test_symmetric_encryption.py
  test_asymmetric_encryption.py
  test_key_management.py
  test_common_pitfalls.py
```

## Try it immediately

```bash
pip install -r requirements.txt
python scripts/demo_all.py
```

## Running the tests

```bash
pytest tests/ -v
```

## Screenshots

### Full demo run
![Demo output](screenshots/demo-all-output.png)
`python scripts/demo_all.py` — walks through password hashing, AES-GCM
encryption, RSA encryption/signing, key rotation, and the pitfall
demonstrations in one pass, with real generated values (not placeholder
text) at every step.

### Test suite
![pytest passing](screenshots/pytest-passing.png)
`pytest tests/ -v` — all 41 tests passing.

41 tests, including the two that matter most: the pitfall demonstrations
are tested to confirm they actually show what they claim (ECB really does
produce identical ciphertext for identical plaintext blocks; the GCM
nonce-reuse XOR relationship really does hold) — a demo that silently
stopped demonstrating its point would be worse than no demo at all.

## Limitations

- RSA key generation defaults to 3072 bits (NIST-recommended for security
  beyond 2030); tests use 2048 for speed, which remains acceptable
  through 2030 but shouldn't be assumed correct indefinitely.
- No hardware security module (HSM) or cloud KMS integration —
  `key_management.py`'s `SECURE_STORAGE_GUIDANCE` documents where keys
  should actually live in production, but the `KeyRing` class itself is
  an in-memory demonstration of rotation *logic*, not a storage backend.
- Elliptic curve cryptography (ECDSA/EdDSA, X25519) isn't covered — RSA
  and AES-GCM cover the core concepts, but a more complete toolkit would
  include EC-based signing (smaller keys, faster) as a natural extension.

## License

MIT — see [LICENSE](./LICENSE).
