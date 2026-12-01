import socket
import json
import time
import secrets
import ipaddress
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from dns_crypto import fingerprint, verify_signature

HOST = "127.0.0.1"
PORT = 15000

# Load the trusted fingerprint
trust_anchor = Path("trust_anchor.txt").read_text().strip()


# Validate the DNS response
def validate_response(response, query):
    try:
        if response["status"] != "SUCCESS":
            return False, response.get("message", "Server error")

        if response["type"] != "DNS_RESPONSE":
            return False, "Invalid response type"

        # Verify the server's public key
        public_key = serialization.load_pem_public_key(
            response["public_key"].encode()
        )

        if not isinstance(public_key, rsa.RSAPublicKey):
            return False, "Invalid public key type"

        if public_key.key_size < 2048:
            return False, "Invalid key size"

        if fingerprint(public_key) != trust_anchor:
            return False, "Untrusted public key"

        if response["key_id"] != trust_anchor:
            return False, "Invalid key identifier"

        # Verify the digital signature
        if not verify_signature(
            public_key, response, response["signature"]
        ):
            return False, "Invalid digital signature"

        # Verify transaction ID and nonce
        if response["transaction_id"] != query["transaction_id"]:
            return False, "Transaction ID mismatch"

        if response["nonce"] != query["nonce"]:
            return False, "Nonce mismatch"

        # Verify the requested DNS record
        if response["name"] != query["name"]:
            return False, "Domain name mismatch"

        if response["record_type"] != query["record_type"]:
            return False, "Record type mismatch"

        if response["record_type"] != "A":
            return False, "Unsupported record type"

        ipaddress.IPv4Address(response["address"])

        # Check the validity period
        now = int(time.time())

        if not response["inception"] <= now < response["expiration"]:
            return False, "Expired or invalid response"

        if response["ttl"] <= 0:
            return False, "Invalid TTL"

        return True, "All validation checks passed"

    except (ValueError, KeyError, TypeError, AttributeError):
        return False, "Malformed DNS response"


def main():
    name = input("Enter domain name: ").strip().lower()
    record_type = input("Enter record type (A): ").strip().upper()

    # Construct DNS query
    query = {
        "type": "DNS_QUERY",
        "transaction_id": secrets.token_hex(8),
        "name": name,
        "record_type": record_type,
        "nonce": secrets.token_hex(16)
    }

    # Send the query and receive the response
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(5)
        client.connect((HOST, PORT))

        try:
            client.send(json.dumps(query).encode())
            data = client.recv(8192)
            response = json.loads(data.decode())

        except (OSError, ValueError):
            print("ERROR: Unable to receive a valid DNS response")
            return

    # Accept the IP address only after validation
    valid, message = validate_response(response, query)

    if valid:
        print("SUCCESS:", message)
        print("Domain:", response["name"])
        print("IP address:", response["address"])
    else:
        print("REJECTED:", message)


if __name__ == "__main__":
    main()