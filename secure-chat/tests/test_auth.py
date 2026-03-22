import pytest
import os
import sys

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from server.auth import AuthManager

@pytest.fixture
def auth_files(tmpdir):
    users_file = str(tmpdir.join("users.json"))
    log_file = str(tmpdir.join("auth_failures.log"))
    return users_file, log_file

def test_auth_manager_creates_files(auth_files):
    users_file, log_file = auth_files
    am = AuthManager(users_file, log_file)
    assert os.path.exists(users_file)
    assert os.path.exists(log_file)
    assert "philemon" in am.users

def test_auth_manager_valid_login(auth_files):
    users_file, log_file = auth_files
    am = AuthManager(users_file, log_file)
    
    assert am.authenticate("philemon", "password") == True

def test_auth_manager_invalid_login(auth_files):
    users_file, log_file = auth_files
    am = AuthManager(users_file, log_file)
    
    assert am.authenticate("philemon", "wrongpassword") == False
    
    with open(log_file, "r") as f:
        log_content = f.read()
    
    assert "Failed auth attempt for 'philemon': Invalid password" in log_content
