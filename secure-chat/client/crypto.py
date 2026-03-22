import os
import time
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.hazmat.backends import default_backend

class CryptoManager:
    def __init__(self):
        self.aes_key = AESGCM.generate_key(bit_length=256)
        self.server_pub_key = None

    def get_aes_key(self) -> bytes:
        return self.aes_key

    def set_server_public_key(self, pub_key_pem: bytes):
        self.server_pub_key = load_pem_public_key(pub_key_pem, backend=default_backend())

    def encrypt_aes_with_rsa(self) -> bytes:
        """Encrypt the AES session key with the server's public RSA key."""
        if not self.server_pub_key:
            raise ValueError("Server public key not set")
            
        return self.server_pub_key.encrypt(
            self.aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

    def encrypt_message(self, plaintext: str) -> bytes:
        """AES-256 GCM encryption. Includes integrity + nonce natively."""
        aesgcm = AESGCM(self.aes_key)
        nonce = os.urandom(12)
        ciphertext = aesgcm.encrypt(nonce, plaintext.encode('utf-8'), None)
        return nonce + ciphertext

    def decrypt_message(self, encrypted_data: bytes) -> str:
        """AES-256 GCM decryption + verification."""
        nonce = encrypted_data[:12]
        ciphertext = encrypted_data[12:]
        aesgcm = AESGCM(self.aes_key)
        return aesgcm.decrypt(nonce, ciphertext, None).decode('utf-8')
