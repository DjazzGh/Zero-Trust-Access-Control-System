import json, hmac, hashlib, base64, os, time

SECRET_KEY = b"securecorp-kdc-master-secret-key-2024"
used_nonces = set()


# ---------- CORE ----------
def _sign(data: bytes):
    return hmac.new(SECRET_KEY, data, hashlib.sha256).digest()


def _b64(x: bytes):
    return base64.urlsafe_b64encode(x).decode()


def _unb64(x: str):
    return base64.urlsafe_b64decode(x.encode())


# ---------- TICKETS ----------
def _xor_crypt(data: bytes, key: bytes):
    #XOR cipher 
    key_hash = hashlib.sha256(key).digest()
    return bytes([b ^ key_hash[i % len(key_hash)] for i, b in enumerate(data)])

def make_ticket(data):
    payload = json.dumps(data, sort_keys=True).encode()
    encrypted = _xor_crypt(payload, SECRET_KEY)
    return f"{_b64(encrypted)}.{_b64(_sign(payload))}"


def read_ticket(token):
    try:
        p, s = token.split(".", 1)
        encrypted, sig = _unb64(p), _unb64(s)
        payload = _xor_crypt(encrypted, SECRET_KEY)
    except Exception:
        raise ValueError("Malformed ticket")

    if not hmac.compare_digest(sig, _sign(payload)):
        raise ValueError("Ticket signature invalid - possible tampering")

    return json.loads(payload)



def make_authenticator(username, session_key):
    payload = json.dumps({"username": username, "timestamp": time.time()}).encode()
    sig = hmac.new(session_key.encode(), payload, hashlib.sha256).digest()
    return f"{_b64(payload)}.{_b64(sig)}"

def verify_authenticator(auth_token, session_key, expected_user):
    try:
        p, s = auth_token.split(".", 1)
        payload, sig = _unb64(p), _unb64(s)
    except Exception:
        raise ValueError("Malformed authenticator")

    # Verify signature using the session_key
    expected_sig = hmac.new(session_key.encode(), payload, hashlib.sha256).digest()
    if not hmac.compare_digest(sig, expected_sig):
        raise ValueError("Authenticator signature invalid")

    data = json.loads(payload)
    if data["username"] != expected_user:
        raise ValueError("Authenticator username mismatch")

    if abs(time.time() - data["timestamp"]) > 300:
        raise ValueError("Authenticator expired (too old)")

    return data


# ---------- NONCE ----------
def new_nonce():
    return _b64(os.urandom(16))


# ---------- VERIFY SERVICE TICKET ----------
def verify_service_ticket(token, authenticator=None):
    t = read_ticket(token)

    if t.get("type") != "SERVICE_TICKET":
        raise ValueError("Not a service ticket")

    if time.time() > t["expires_at"]:
        raise ValueError("Service ticket expired")

    
    if authenticator:
        if authenticator in used_nonces:
            raise ValueError("Replay attack: authenticator already used")
        used_nonces.add(authenticator)
        verify_authenticator(authenticator, t["session_key"], t["username"])
    else:
        n = t.get("nonce")
        if n and n in used_nonces:
            raise ValueError("Replay attack: ticket nonce already used")
        if n:
            used_nonces.add(n)

    return t