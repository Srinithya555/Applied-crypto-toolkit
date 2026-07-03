# Applied Cryptography Toolkit

Correct implementations of password hashing, symmetric/asymmetric
encryption, digital signatures, and key rotation — paired with working
demonstrations of the mistakes that make each one fail, not just
descriptions of them. This ties into the rest of my security engineering
portfolio — the other projects there assume correct crypto as a building
block (the OAuth provider's RS256 JWTs, the RBAC audit log's SHA-256
token hashing); this one is about the primitives themselves.

## Why "demonstrate, don't just describe" matters here

Anyone can write "don't use MD5 for passwords" in a README. This project
proves it: `demonstrate_ecb_pattern_leakage()` actually encrypts repeated
plaintext blocks with ECB mode and shows the identical ciphertext output;
`demonstrate_gcm_nonce_reuse_catastrophe()` actually reuses a nonce and
shows the XOR relationship that leaks both plaintexts. Being able to run
and explain these demos is a stronger interview signal than reciting the
same facts from memory.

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

## What's implemented, and why each choice

**Password hashing — scrypt, not bcrypt/argon2.** Uses `hashlib.scrypt`
(built into the Python standard library since 3.6) rather than an
external `bcrypt`/`argon2` dependency. This is a legitimate NIST-recognized
choice, not a compromise — argon2id is the current general
recommendation where available, scrypt is a well-established memory-hard
alternative with the same core property. Cost parameters are documented
as needing periodic re-tuning as hardware improves, same as bcrypt's cost
factor.

**Symmetric encryption — AES-256-GCM, not AES-CBC.** GCM is authenticated
(AEAD) — it detects tampering and fails loudly. CBC alone provides no
integrity check, which is what enables padding oracle attacks (a real,
exploited vulnerability class). Verified: tampering with ciphertext or
using the wrong key both correctly raise `InvalidTag` rather than
silently producing garbage plaintext.

**Asymmetric — RSA-OAEP for encryption, RSA-PSS for signatures**, not the
older PKCS#1 v1.5 padding for either (OAEP replaces PKCS#1 v1.5
encryption because the latter enables the Bleichenbacher padding oracle
attack; PSS is the modern recommendation over PKCS#1 v1.5 signing).

**Key rotation, not just key generation.** `KeyRing` models the actual
operational challenge: old keys must remain retrievable after rotation
(for decrypting/verifying old data) while new operations use the new key
— retiring a key is a distinct, deliberate step from rotating to a new
one, not an automatic side effect.

## Running the tests

```bash
pytest tests/ -v
```

41 tests, including the two that matter most: the pitfall demonstrations
are tested to confirm they actually show what they claim (ECB really does
produce identical ciphertext for identical plaintext blocks; the GCM
nonce-reuse XOR relationship really does hold) — a demo that silently
stopped demonstrating its point would be worse than no demo at all.

## An honest finding about the timing-attack demo

While building `demonstrate_timing_unsafe_comparison()`, my first version
(32-byte secret, single timing measurement) showed **no reliable
difference** between naive `==` and `hmac.compare_digest` — the timing
signal was smaller than my test machine's own measurement noise. I increased
the secret length to 1000 bytes and switched to taking the minimum across
5 trials (a standard technique for reducing noise sensitivity in timing
measurement), which revealed a real ~15-20% difference in one run — but
running it repeatedly still produced **inconsistent results across runs**,
occasionally even reversed.

I kept this in, documented honestly, rather than cherry-picking a good
run and presenting it as reliable. This is itself a genuine, useful thing
to understand: real timing-attack research needs thousands to millions of
samples and careful statistics specifically *because* noise this large is
normal, especially on shared/virtualized hardware. The structural
argument (`==` short-circuits, `compare_digest` doesn't) is
environment-independent and is the actual takeaway — this demo's specific
numbers on any given run are not proof of anything on their own.

## Known limitations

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
