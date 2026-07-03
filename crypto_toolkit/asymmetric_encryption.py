"""
RSA encryption and digital signatures. Two DIFFERENT operations that are
easy to conflate:

- Encryption: sender uses the RECIPIENT'S public key so only the
  recipient (holding the private key) can decrypt. Answers "can only the
  intended reader see this."
- Signing: sender uses their OWN private key; anyone with the sender's
  public key can verify. Answers "did this really come from the claimed
  sender, and is it unmodified."

Using OAEP padding for encryption (not the older, broken PKCS#1 v1.5
padding, which is vulnerable to the Bleichenbacher padding oracle attack)
and PSS padding for signatures (the modern recommendation over PKCS#1
v1.5 signing, which has its own — different — weaknesses).
"""
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization

RSA_KEY_SIZE = 3072  # NIST-recommended minimum for security beyond 2030; 2048 remains acceptable through 2030


def generate_rsa_keypair(key_size: int = RSA_KEY_SIZE):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    return private_key, private_key.public_key()


def encrypt_with_public_key(plaintext: bytes, public_key) -> bytes:
    return public_key.encrypt(
        plaintext,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )


def decrypt_with_private_key(ciphertext: bytes, private_key) -> bytes:
    return private_key.decrypt(
        ciphertext,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )


def sign_message(message: bytes, private_key) -> bytes:
    return private_key.sign(
        message,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )


def verify_signature(message: bytes, signature: bytes, public_key) -> bool:
    """Returns True/False rather than letting InvalidSignature propagate —
    callers checking 'is this valid' shouldn't need a try/except for the
    common case, though the underlying exception is still available for
    callers who want to distinguish tampering from a malformed signature."""
    from cryptography.exceptions import InvalidSignature
    try:
        public_key.verify(
            signature, message,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        return True
    except InvalidSignature:
        return False


def serialize_public_key(public_key) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM, format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def serialize_private_key(private_key, password: bytes = None) -> bytes:
    encryption = serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM, format=serialization.PrivateFormat.PKCS8, encryption_algorithm=encryption,
    )
