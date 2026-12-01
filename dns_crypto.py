import json
import base64
import hashlib
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding


# Generate or load the server's private key
def load_or_generate_key(filename="private_key.pem"):
    path = Path(filename)

    if path.exists():
        return serialization.load_pem_private_key(
            path.read_bytes(), password=None
        )

    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )

    path.write_bytes(private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ))

    return private_key


# Export the public key
def export_public_key(public_key):
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )


# Calculate the public key fingerprint
def fingerprint(public_key):
    return hashlib.sha256(
        export_public_key(public_key)
    ).hexdigest()


# Create a deterministic representation of the response
def canonical_record(response):
    fields = [
        "type", "transaction_id", "name",
        "record_type", "address", "ttl",
        "key_id", "nonce", "inception",
        "expiration", "status"
    ]

    record = {field: response[field] for field in fields}

    return json.dumps(
        record, sort_keys=True, separators=(",", ":")
    ).encode()


# Digitally sign the DNS response
def sign_record(private_key, response):
    signature = private_key.sign(
        canonical_record(response),
        padding.PKCS1v15(),
        hashes.SHA256()
    )

    return base64.b64encode(signature).decode()


# Verify the digital signature
def verify_signature(public_key, response, signature):
    try:
        public_key.verify(
            base64.b64decode(signature, validate=True),
            canonical_record(response),
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        return True

    except (InvalidSignature, ValueError, KeyError, TypeError):
        return False