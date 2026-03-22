import socket
import threading
import json
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from common.protocol import parse_message, create_message
from server.keymanager import KeyManager
from server.auth import AuthManager
from common.utils import b64_decode, b64_encode

class ClientHandler(threading.Thread):
    def __init__(self, conn: socket.socket, addr, server_state):
        super().__init__()
        self.conn = conn
        self.addr = addr
        self.server_state = server_state 
        self.username = None
        self.aes_key = None

    def send_json(self, msg_dict: dict):
       
        msg_str = json.dumps(msg_dict) + "\n"
        self.conn.sendall(msg_str.encode('utf-8'))

    def run(self):
        try:
            self._handle_handshake()
            self._handle_auth()
            self._chat_loop()
        except Exception as e:
            print(f"[!] Error handling client {self.addr}: {e}")
        finally:
            self.conn.close()
            if self.username and self.username in self.server_state['clients']:
                del self.server_state['clients'][self.username]
                print(f"[*] {self.username} disconnected.")
                self.server_state['broadcast'](f"User {self.username} left the chat.", "server")

    def _handle_handshake(self):
        msg = parse_message(self.conn.recv(4096).decode('utf-8'))
        if msg.get("type") != "handshake_req":
            raise Exception("Invalid handshake")
        
        km: KeyManager = self.server_state['key_manager']
        pub_key_pem = km.get_public_key_pem()

        self.send_json({"type": "handshake_res", "payload": b64_encode(pub_key_pem)})

        msg2 = parse_message(self.conn.recv(4096).decode('utf-8'))
        if msg2.get("type") != "key_exchange":
            raise Exception("Expected AES key exchange")
        
        enc_aes = b64_decode(msg2.get("payload", ""))
        self.aes_key = km.decrypt_aes_key(enc_aes)
        self.send_json({"type": "key_exchange_ok", "payload": "OK"})

    def _handle_auth(self):
        msg = parse_message(self.conn.recv(4096).decode('utf-8'))
        if msg.get("type") != "auth_req":
            raise Exception("Expected Auth Request")
            
        username = msg.get("sender")
       
        payload_b64 = msg.get("payload", "")
        
        aesgcm = AESGCM(self.aes_key)
        raw_payload = b64_decode(payload_b64)
        nonce = raw_payload[:12]
        ciphertext = raw_payload[12:]
        try:
            password = aesgcm.decrypt(nonce, ciphertext, None).decode('utf-8')
        except Exception:
            raise Exception("Could not decrypt auth payload")

        auth: AuthManager = self.server_state['auth_manager']
        if auth.authenticate(username, password):
            self.username = username
            self.server_state['clients'][username] = self
            self.send_json({"type": "auth_ok", "payload": "Success"})
            print(f"[*] {username} authenticated.")
            self.server_state['broadcast'](f"User {username} joined the chat.", "server")
        else:
            self.send_json({"type": "error", "payload": "Authentication failed"})
            raise Exception("Auth failed")

    def _chat_loop(self):
        buffer = ""
        while True:
            data = self.conn.recv(4096)
            if not data:
                break
            
            buffer += data.decode('utf-8')
            while '\n' in buffer:
                line, buffer = buffer.split('\n', 1)
                if not line.strip(): continue
                msg = parse_message(line)
                if msg.get("type") == "message":
                    self.server_state['route_message'](self, msg)

    def decrypt_payload(self, b64_payload: str) -> str:
        raw_payload = b64_decode(b64_payload)
        nonce, ciphertext = raw_payload[:12], raw_payload[12:]
        aesgcm = AESGCM(self.aes_key)
        return aesgcm.decrypt(nonce, ciphertext, None).decode('utf-8')

    def encrypt_payload(self, text: str) -> str:
        aesgcm = AESGCM(self.aes_key)
        nonce = os.urandom(12)
        ciphertext = aesgcm.encrypt(nonce, text.encode('utf-8'), None)
        return b64_encode(nonce + ciphertext)
