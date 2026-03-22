import json
import os
import time
from common.utils import hash_password, generate_salt

class AuthManager:
    def __init__(self, users_file: str, log_file: str):
        self.users_file = users_file
        self.log_file = log_file
        self.users = {}
        self._ensure_files()
        self._load_users()

    def _ensure_files(self):
        os.makedirs(os.path.dirname(self.users_file), exist_ok=True)
        os.makedirs(os.path.dirname(self.log_file), exist_ok=True)
        if not os.path.exists(self.users_file):
            default_salt = generate_salt()
            default_hash = hash_password("password", default_salt)
            self.users = {"philemon": {"salt": default_salt, "hash": default_hash}}
            with open(self.users_file, "w") as f:
                json.dump(self.users, f, indent=4)
        if not os.path.exists(self.log_file):
            with open(self.log_file, "w") as f:
                pass

    def _load_users(self):
        with open(self.users_file, "r") as f:
            self.users = json.load(f)

    def authenticate(self, username: str, password_attempt: str) -> bool:
        """Login validation."""
        user_data = self.users.get(username)
        if not user_data:
            self._log_failure(username, "User not found")
            return False
        
        salt = user_data["salt"]
        expected_hash = user_data["hash"]
        actual_hash = hash_password(password_attempt, salt)

        if actual_hash == expected_hash:
            return True
        
        self._log_failure(username, "Invalid password")
        return False

    def _log_failure(self, username: str, reason: str):
        """Logs failed attempts to storage/logs/auth_failures.log"""
        with open(self.log_file, "a") as f:
            f.write(f"[{time.ctime()}] Failed auth attempt for '{username}': {reason}\n")
