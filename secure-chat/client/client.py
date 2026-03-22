import socket
import threading
import json
import sys
import os
import uuid
import time

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from client.crypto import CryptoManager
from client.session import ClientSession
from client.display import display_info, display_success, display_error, display_message
from common.protocol import create_handshake_request, create_auth_request, create_message, parse_message
from common.utils import b64_encode, b64_decode

class SecureChatClient:
    def __init__(self, host='127.0.0.1', port=5000):
        self.host = host
        self.port = port
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.crypto = CryptoManager()
        self.session = ClientSession()
        self.running = True

    def connect(self):
        try:
            self.sock.connect((self.host, self.port))
            display_success(f"Connected to {self.host}:{self.port}")
            self._do_handshake()
            if self._do_auth():
                self.session.connected = True
                threading.Thread(target=self._receive_loop, daemon=True).start()
                self._send_loop()
        except KeyboardInterrupt:
            display_info("Disconnecting...")
        except Exception as e:
            display_error(f"Connection error: {e}")
        finally:
            self.running = False
            self.sock.close()

    def _send_json(self, msg_dict: dict):
        msg_str = json.dumps(msg_dict) + "\n"
        self.sock.sendall(msg_str.encode('utf-8'))

    def _recv_json(self) -> dict:
        buffer = ""
        while not '\n' in buffer:
            chunk = self.sock.recv(4096).decode('utf-8')
            if not chunk:
                return {}
            buffer += chunk
        line, _ = buffer.split('\n', 1)
        return parse_message(line)

    def _do_handshake(self):
        display_info("Starting secure handshake...")
        self.sock.sendall((create_handshake_request() + "\n").encode('utf-8'))
        
        res = self._recv_json()
        if res.get("type") != "handshake_res":
            raise Exception("Failed to get public key from server")
            
        pub_key_pem = b64_decode(res.get("payload", ""))
        self.crypto.set_server_public_key(pub_key_pem)
        
        enc_aes_key = self.crypto.encrypt_aes_with_rsa()
        self._send_json({"type": "key_exchange", "payload": b64_encode(enc_aes_key)})
        
        conf = self._recv_json()
        if conf.get("type") != "key_exchange_ok":
            raise Exception("Key exchange rejected by server")
            
        display_success("Secure connection established (AES-256-GCM E2EE).")

    def _do_auth(self) -> bool:
        username = input("Username: ")
        password = input("Password: ")
        
        auth_payload_enc = self.crypto.encrypt_message(password)
        req = {"type": "auth_req", "sender": username, "payload": b64_encode(auth_payload_enc)}
        self._send_json(req)
        
        res = self._recv_json()
        if res.get("type") == "auth_ok":
            display_success(f"Authenticated as {username}")
            self.session.username = username
            return True
        else:
            display_error(f"Authentication failed: {res.get('payload', '')}")
            return False

    def _receive_loop(self):
        buffer = ""
        while self.running:
            try:
                data = self.sock.recv(4096)
                if not data:
                    break
                
                buffer += data.decode('utf-8')
                while '\n' in buffer:
                    line, buffer = buffer.split('\n', 1)
                    if not line.strip(): continue
                    msg = parse_message(line)
                    self._process_incoming(msg)
            except Exception as e:
                if self.running: display_error(f"Receive error: {e}")
                self.running = False
                break

    def _process_incoming(self, msg: dict):
        msg_type = msg.get("type")
        sender = msg.get("sender")
        payload = msg.get("payload")
        ts = msg.get("timestamp")

        if msg_type in ["message", "server_msg"]:
            try:
                decrypted_payload = self.crypto.decrypt_message(b64_decode(payload))
                
                if not self.session.is_fresh(ts):
                    display_error(f"Replay attack detected! Dropped message from {sender}")
                    return
                
                self.session.update_timestamp(ts)
                display_message(sender, decrypted_payload, ts)
            except Exception:
                display_error(f"Failed to decrypt message from {sender}")

    def _send_loop(self):
        while self.running:
            try:
                text = input()
                if not text: continue
                
                # We need to print terminal move up \033[A and clear line \033[K 
                # so the input line is replaced by the formatted message
                sys.stdout.write("\033[F\033[K")
                sys.stdout.flush()

                if text.lower() == '/quit':
                    self.running = False
                    break
                
                encrypted_payload = b64_encode(self.crypto.encrypt_message(text))
                ts = int(time.time())
                
                msg_dict = {
                    "type": "message",
                    "sender": self.session.username,
                    "timestamp": ts,
                    "nonce": str(uuid.uuid4()),
                    "payload": encrypted_payload
                }
                self._send_json(msg_dict)
                display_message(self.session.username, text, ts, is_me=True)
            except Exception as e:
                display_error(f"Send error: {e}")

if __name__ == "__main__":
    client = SecureChatClient()
    client.connect()
