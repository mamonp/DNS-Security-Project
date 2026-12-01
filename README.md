# DNS Security Simulation

CSC 154 - DNS Security Simulation Project

## Overview

This project simulates DNSSEC using a Python DNS server
and client. The server signs DNS responses, and the client
verifies their authenticity and integrity before accepting
an IP address.

## Requirements

- Python 3
- cryptography library

## Setup

Create a virtual environment:

```powershell
python -m venv .venv
```

Install dependencies:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

## Running the Server

```powershell
.\.venv\Scripts\python.exe server.py
```

The server runs on 127.0.0.1 using UDP port 15000.
It generates or loads an RSA-2048 key pair.

Copy the public key fingerprint displayed by the server
into a file named trust_anchor.txt. This establishes
the client's trusted fingerprint for the local simulation.

## Running the Client

Open a separate terminal and run:

```powershell
.\.venv\Scripts\python.exe client.py
```

Enter a domain name and record type A.

## Available DNS Records

| Domain | Type | IP Address |
|---|---|---|
| www.example.com | A | 192.168.1.10 |
| mail.example.com | A | 192.168.1.20 |

## Security Design

The server uses RSA-2048 and SHA-256 digital signatures.
DNS responses are serialized into deterministic JSON
before signing.

All response fields except the public key and signature
are covered by the digital signature. The public key is
validated separately against the trusted fingerprint.

The client verifies the public key, signature, transaction
ID, nonce, domain name, record type, IP address, TTL,
and validity period before accepting a response.

## Testing

Run the local cryptographic tests:

```powershell
.\.venv\Scripts\python.exe test_crypto.py
```

With the server running, execute the security tests:

```powershell
.\.venv\Scripts\python.exe test_security.py
```

The tests demonstrate rejection of modified records,
modified IP addresses, corrupted signatures, incorrect
keys, key substitution, replayed responses, incorrect
nonces, and expired responses.

Expiration is tested using a simulated clock.