from rich.console import Console
from rich.theme import Theme
import time

custom_theme = Theme({
    "info": "cyan",
    "warning": "yellow",
    "error": "bold red",
    "success": "bold green",
    "me": "bold bright_blue",
    "server": "bold magenta",
    "other": "bold bright_green",
    "timestamp": "dim white"
})

console = Console(theme=custom_theme)

def display_info(msg: str):
    console.print(f"[info][*] {msg}[/info]")

def display_success(msg: str):
    console.print(f"[success][+] {msg}[/success]")

def display_error(msg: str):
    console.print(f"[error][!] {msg}[/error]")

def display_warning(msg: str):
    console.print(f"[warning][-] {msg}[/warning]")

def display_message(sender: str, payload: str, ts: int, is_me: bool = False):
    time_str = time.strftime('%H:%M:%S', time.localtime(ts))
    
    if sender == "server":
        style = "server"
    elif is_me:
        style = "me"
    else:
        style = "other"
        
    sender_tag = f"[{style}]<{sender}>[/{style}]"
    ts_tag = f"[timestamp]({time_str})[/timestamp]"
    
    # Simple workaround for rich formatting issues inside user payload
    safe_payload = payload.replace("[", "\\[")
    
    console.print(f"{ts_tag} {sender_tag} {safe_payload}")
