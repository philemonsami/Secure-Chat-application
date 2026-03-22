import socket
import os
import sys


sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from server.keymanager import KeyManager
from server.auth import AuthManager
from server.handlers import ClientHandler
from common.protocol import create_message

class SecureChatServer:
    def __init__(self, host='0.0.0.0', port=5000):
        self.host = host
        self.port = port
        
        base_dir = os.path.dirname(os.path.dirname(__file__))
        key_dir = os.path.join(base_dir, 'storage', 'keys')
        users_file = os.path.join(base_dir, 'storage', 'users.json')
        log_file = os.path.join(base_dir, 'storage', 'logs', 'auth_failures.log')

        self.key_manager = KeyManager(key_dir)
        self.auth_manager = AuthManager(users_file, log_file)
        
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_socket.bind((self.host, self.port))
        
        self.state = {
            'key_manager': self.key_manager,
            'auth_manager': self.auth_manager,
            'clients': {},  # username -> handler
            'route_message': self.route_message,
            'broadcast': self.broadcast
        }

    def start(self):
        self.server_socket.listen(5)
        print(f"[*] Server listening on {self.host}:{self.port}")
        
        try:
            while True:
                conn, addr = self.server_socket.accept()
                print(f"[*] Connection from {addr}")
                handler = ClientHandler(conn, addr, self.state)
                handler.start()
        except KeyboardInterrupt:
            print("[*] Server shutting down.")
        finally:
            self.server_socket.close()

    def route_message(self, sender_handler: ClientHandler, msg_dict: dict):
        try:
           
            plaintext = sender_handler.decrypt_payload(msg_dict.get("payload", ""))
            sender_name = msg_dict.get("sender")

            for user, handler in list(self.state['clients'].items()):
                if user != sender_name:
                    try:
                        encrypted_payload = handler.encrypt_payload(plaintext)
                        
                        forward_msg = {
                            "type": "message",
                            "sender": sender_name,
                            "timestamp": msg_dict.get("timestamp"),
                            "nonce": msg_dict.get("nonce"),
                            "payload": encrypted_payload
                        }
                        handler.send_json(forward_msg)
                    except Exception as e:
                        print(f"[!] Error forwarding to {user}: {e}")
        except Exception as e:
            print(f"[!] Dropping invalid encrypted message: {e}")

    def broadcast(self, text: str, sender: str = "server"):
        # Server plain messages, encrypt them for each client
        for user, handler in list(self.state['clients'].items()):
            try:
                enc_text = handler.encrypt_payload(text)
                forward_msg = {
                    "type": "server_msg",
                    "sender": sender,
                    "payload": enc_text
                }
                handler.send_json(forward_msg)
            except:
                pass

if __name__ == "__main__":
    server = SecureChatServer()
    server.start()
