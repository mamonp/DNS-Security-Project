import socket
import json
import time
from pathlib import Path
from dns_crypto import (
    load_or_generate_key,
    export_public_key,
    fingerprint,
    sign_record
)

HOST = "127.0.0.1"
PORT = 15000

# Load DNS records and server keys
records = json.loads(Path("records.json").read_text())
private_key = load_or_generate_key()
public_key = private_key.public_key()
key_id = fingerprint(public_key)

# Export the public key
Path("public_key.pem").write_bytes(
    export_public_key(public_key)
)


def handle_query(query):
    name = query["name"]
    record_type = query["record_type"]

    print(f"Received query: {name} ({record_type})")

    # Check record type
    if record_type != "A":
        return {
            "status": "ERROR",
            "message": "Unsupported record type"
        }

    # Check domain name
    if name not in records:
        return {
            "status": "ERROR",
            "message": "Unknown domain name"
        }

    now = int(time.time())

    # Construct DNS response
    response = {
        "type": "DNS_RESPONSE",
        "transaction_id": query["transaction_id"],
        "name": name,
        "record_type": record_type,
        "address": records[name][record_type],
        "ttl": 300,
        "key_id": key_id,
        "nonce": query["nonce"],
        "inception": now,
        "expiration": now + 300,
        "status": "SUCCESS"
    }

    # Sign the response
    response["signature"] = sign_record(
        private_key, response
    )

    response["public_key"] = export_public_key(
        public_key
    ).decode()

    print(f"Sending signed response: {response['address']}")

    return response


# Start the UDP server
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
    server.bind((HOST, PORT))

    print(f"DNS server running on {HOST}:{PORT}")
    print(f"Public key fingerprint: {key_id}")
    print("Waiting for DNS queries...")

    while True:
        data, client = server.recvfrom(8192)

        try:
            query = json.loads(data.decode())
            response = handle_query(query)

        except (ValueError, KeyError, TypeError):
            response = {
                "status": "ERROR",
                "message": "Invalid DNS query"
            }

        server.sendto(
            json.dumps(response).encode(), client
        )