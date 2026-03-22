import os
import base64
import hashlib

def generate_random_bytes(length: int = 32) -> bytes:
    """Generate cryptographically secure random bytes."""
    return os.urandom(length)

def b64_encode(data: bytes) -> str:
    """Base64 encode bytes to string."""
    return base64.b64encode(data).decode('utf-8')

def b64_decode(data: str) -> bytes:
    """Base64 decode string to bytes."""
    return base64.b64decode(data.encode('utf-8'))

def hash_password(password: str, saltHex: str) -> str:
    """Hash a password with a salt using SHA-256."""
    hasher = hashlib.sha256()
    hasher.update(bytes.fromhex(saltHex) + password.encode('utf-8'))
    return hasher.hexdigest()

def generate_salt() -> str:
    """Generate a random salt (hex)."""
    return generate_random_bytes(16).hex()
