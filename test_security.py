import socket
import json
import secrets
import base64
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric import rsa
from dns_crypto import export_public_key, fingerprint, sign_record
from client import validate_response

# Request a genuine signed response
query = {
    "type": "DNS_QUERY",
    "transaction_id": secrets.token_hex(8),
    "name": "www.example.com",
    "record_type": "A",
    "nonce": secrets.token_hex(16)
}

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
    client.settimeout(5)
    client.sendto(
        json.dumps(query).encode(),
        ("127.0.0.1", 15000)
    )
    data, _ = client.recvfrom(8192)
    response = json.loads(data.decode())


def test(name, response, query):
    valid, message = validate_response(response, query)
    status = "ACCEPTED" if valid else "REJECTED"
    print(f"{name}: {status} - {message}")


# Test 1: Original response
test("Valid response", response, query)

# Test 2: Modified IP address
modified = response.copy()
modified["address"] = "192.168.1.99"
test("Modified IP", modified, query)

# Test 3: Corrupted signature
modified = response.copy()
signature = bytearray(base64.b64decode(response["signature"]))
signature[0] ^= 1
modified["signature"] = base64.b64encode(signature).decode()
test("Corrupted signature", modified, query)

# Test 4: Key substitution
wrong_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
)

modified = response.copy()
modified["public_key"] = export_public_key(
    wrong_key.public_key()
).decode()
modified["key_id"] = fingerprint(wrong_key.public_key())
modified["signature"] = sign_record(wrong_key, modified)

test("Key substitution", modified, query)

# Test 5: Replay an old response against a new query
new_query = query.copy()
new_query["transaction_id"] = secrets.token_hex(8)
new_query["nonce"] = secrets.token_hex(16)
test("Replay", response, new_query)

# Test 6: Incorrect nonce
new_query = query.copy()
new_query["nonce"] = secrets.token_hex(16)
test("Incorrect nonce", response, new_query)

# Test 7: Simulate an expired response
with patch("client.time.time",
           return_value=response["expiration"] + 1):
    test("Expired response", response, query)