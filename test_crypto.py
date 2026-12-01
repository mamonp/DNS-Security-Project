from dns_crypto import *
from cryptography.hazmat.primitives.asymmetric import rsa
import time

private_key = load_or_generate_key()
public_key = private_key.public_key()

response = {
    "type": "DNS_RESPONSE",
    "transaction_id": "abc123",
    "name": "www.example.com",
    "record_type": "A",
    "address": "192.168.1.10",
    "ttl": 300,
    "key_id": fingerprint(public_key),
    "nonce": "test123",
    "inception": int(time.time()),
    "expiration": int(time.time()) + 300,
    "status": "SUCCESS"
}

signature = sign_record(private_key, response)

# Test 1: Valid signature
print("Valid signature:",
      verify_signature(public_key, response, signature))

# Test 2: Modified domain name
modified = response.copy()
modified["name"] = "mail.example.com"
print("Modified record:",
      verify_signature(public_key, modified, signature))

# Test 3: Modified IP address
modified = response.copy()
modified["address"] = "192.168.1.99"
print("Modified IP:",
      verify_signature(public_key, modified, signature))

# Test 4: Incorrect public key
wrong_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
).public_key()

print("Incorrect key:",
      verify_signature(wrong_key, response, signature))

# Test 5: Corrupted signature
corrupted = bytearray(base64.b64decode(signature))
corrupted[0] ^= 1
corrupted = base64.b64encode(corrupted).decode()

print("Corrupted signature:",
      verify_signature(public_key, response, corrupted))