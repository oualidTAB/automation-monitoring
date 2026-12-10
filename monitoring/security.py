"""Authenticatie en cryptografische controle voor agents en dashboardgebruikers."""
import hashlib
import hmac
import os
import re
import time
from functools import wraps
from flask import abort, request, session
from werkzeug.security import check_password_hash, generate_password_hash
from .database import get_db, register_nonce

API_TOKEN = os.environ.get("MONITOR_API_TOKEN", "supercooletoken")


def create_signature(timestamp, nonce, body, token=None):
    """Maakt een HMAC-SHA256-handtekening over tijdstempel, nonce en requestbody."""
    secret = (token or API_TOKEN).encode("utf-8")
    message = str(timestamp).encode() + b"." + nonce.encode() + b"." + body
    return hmac.new(secret, message, hashlib.sha256).hexdigest()


def verify_agent_request():
    """Controleert token, HMAC-handtekening, tijdvenster en eenmalige nonce."""
    token = request.headers.get("X-Monitor-Token", "")
    timestamp_text = request.headers.get("X-Monitor-Timestamp", "")
    nonce = request.headers.get("X-Monitor-Nonce", "")
    signature = request.headers.get("X-Monitor-Signature", "")
    if not hmac.compare_digest(token, API_TOKEN):
        return False
    if not timestamp_text.isdigit() or not re.fullmatch(r"[a-f0-9]{32}", nonce):
        return False
    timestamp = int(timestamp_text)
    if abs(int(time.time()) - timestamp) > 300:
        return False
    expected = create_signature(timestamp_text, nonce, request.get_data(cache=True))
    if not hmac.compare_digest(signature, expected):
        return False
    return register_nonce(nonce, timestamp)


def login_required(function):
    """Beperkt een dashboardroute tot ingelogde gebruikers."""
    @wraps(function)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            return __import__("flask").redirect(__import__("flask").url_for("login"))
        return function(*args, **kwargs)
    return wrapped


def admin_required(function):
    """Beperkt een route tot ingelogde beheerders."""
    @wraps(function)
    def wrapped(*args, **kwargs):
        if not session.get("user_id"):
            return __import__("flask").redirect(__import__("flask").url_for("login"))
        if session.get("role") != "admin":
            abort(403)
        return function(*args, **kwargs)
    return wrapped


def create_user(username, password, role="viewer"):
    """Maakt een gebruiker aan met een veilige Werkzeug-wachtwoordhash."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,40}", username):
        raise ValueError("Gebruikersnaam moet 3-40 letters, cijfers of ._- bevatten")
    if len(password) < 12:
        raise ValueError("Wachtwoord moet minimaal 12 tekens bevatten")
    if role not in ("admin", "viewer"):
        raise ValueError("Ongeldige rol")
    with get_db() as db:
        db.execute(
            "INSERT INTO users(username,password_hash,role,created_at) VALUES(?,?,?,datetime('now'))",
            (username, generate_password_hash(password), role)
        )


def authenticate_user(username, password):
    """Controleert een wachtwoord en geeft het account terug bij succes."""
    with get_db() as db:
        user = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
    if user and check_password_hash(user["password_hash"], password):
        return dict(user)
    return None
