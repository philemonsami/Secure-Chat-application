import json
import time
import uuid

def create_message(msg_type: str, sender: str, payload: str) -> str:
    """Create a standardized JSON-wrapped message structure."""
    message = {
        "type": msg_type,
        "sender": sender,
        "timestamp": int(time.time()),
        "nonce": str(uuid.uuid4()),
        "payload": payload
    }
    return json.dumps(message)

def parse_message(json_str: str) -> dict:
    """Parse string to JSON message dictionary."""
    try:
        return json.loads(json_str)
    except Exception:
        return {}

def create_handshake_request() -> str:
    """Request server public key."""
    return create_message("handshake_req", "client", "")

def create_auth_request(username: str, enc_credentials: str) -> str:
    """Authentication request wrapper."""
    return create_message("auth_req", username, enc_credentials)

def create_error_response(error_msg: str) -> str:
    """Standardized error response."""
    return create_message("error", "server", error_msg)
