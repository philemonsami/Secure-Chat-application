import pytest
import json
import sys
import os

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common.protocol import create_message, parse_message, create_handshake_request

def test_create_message():
    msg = create_message("test", "alice", "data")
    msg_dict = json.loads(msg)
    
    assert msg_dict["type"] == "test"
    assert msg_dict["sender"] == "alice"
    assert msg_dict["payload"] == "data"
    assert "timestamp" in msg_dict
    assert "nonce" in msg_dict

def test_parse_message():
    raw_str = '{"type": "info", "sender": "bob", "payload": "hi"}'
    parsed = parse_message(raw_str)
    
    assert parsed["type"] == "info"
    assert parsed["sender"] == "bob"

def test_create_handshake():
    req = create_handshake_request()
    req_dict = json.loads(req)
    assert req_dict["type"] == "handshake_req"
