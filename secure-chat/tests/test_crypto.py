import pytest
import sys
import os

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from client.crypto import CryptoManager
from server.keymanager import KeyManager

@pytest.fixture
def keys_dir(tmpdir):
    return str(tmpdir.mkdir("keys"))

def test_rsa_key_exchange(keys_dir):
    server_km = KeyManager(keys_dir)
    client_cm = CryptoManager()
    
    pub_pem = server_km.get_public_key_pem()
    client_cm.set_server_public_key(pub_pem)
    
    enc_aes_key = client_cm.encrypt_aes_with_rsa()
    dec_aes_key = server_km.decrypt_aes_key(enc_aes_key)
    
    assert client_cm.get_aes_key() == dec_aes_key

def test_aes_message_encryption():
    cm = CryptoManager() 
    original_text = "Hello Secure World!"
    
    encrypted_blob = cm.encrypt_message(original_text)
    decrypted_text = cm.decrypt_message(encrypted_blob)
    
    assert decrypted_text == original_text
