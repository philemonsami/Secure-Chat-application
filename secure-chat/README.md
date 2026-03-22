# CipherSamuel Secure Chat — End-to-End Encrypted Communication System

## Overview
A secure real-time chat system with end-to-end encryption (E2EE) using modern cryptography.

## Features
- Client ↔ Server encrypted communication
- End-to-end message encryption between users
- User authentication
- Message integrity validation
- Replay-attack protection
- Logging of failed auth attempts
- CLI-based chat interface

## Cryptography Used
- **RSA**: For secure key exchange and server authentication.
- **AES-256-GCM**: For authenticated symmetric message encryption.
- **HMAC / SHA-256**: For message integrity and password hashing.
- Nonce and timestamps for replay-attack prevention.

## Project Structure
Provides standard separation of concerns:
- `server/`: Server logic, authentications, TCP handlers, and key management.
- `client/`: Client-side logic, encryption handlers, session store, and terminal UI.
- `common/`: Shared utilities and protocol structures.
- `storage/`: User accounts, key pairs, and auth logs.
- `tests/`: Pytest suite for cryptographic verifications.

## Key Exchange Flow
1. Client connects and requests the Server's RSA Public Key.
2. Client generates a random AES-256 session key.
3. Client encrypts the AES session key with the Server's RSA Public Key and sends it to the server.
4. Server decrypts the AES key using its private RSA key.
5. All future messages between client and server are encrypted using this AES key.

## Message Encryption Flow
All application-level chat messages between users are fully encrypted and signed using the symmetric keys established during the handshake phase, with unique nonces and timestamps verifying each message's freshness.

## Server Setup
1. `pip install -r requirements.txt`
2. `cd secure-chat`
3. `python -m server.server`

## Client Setup
1. `pip install -r requirements.txt`
2. `cd secure-chat`
3. `python -m client.client`

## Example Session
- Client requests connection, server accepts.
- Authentication prompts for username/password.
- Messages sent have rich formatting and E2EE properties active.

## Security Considerations
- Uses modern cryptographic primitives (AES-GCM, RSA-OAEP).
- Passwords are salted and hashed.
- Replay attacks are mitigated by validating nonces and freshness properties via timestamps.

## Future Add-ons
- Forward secrecy implementation using ECDHE.
- Group chat E2EE via Sender Keys (Signal protocol style).
- PostgreSQL integration instead of local JSON storage.
