import json, time, os, sys
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from lib.crypto_utils import make_ticket, read_ticket, new_nonce, used_nonces

USER_FILE = os.path.join(os.path.dirname(__file__), "users.json")
LOG_FILE = os.path.join(os.path.dirname(os.path.dirname(__file__)), "logs", "auth.log")

TGT_TTL = 3600
SERVICE_TTL = 300


def load_users():
    try:
        with open(USER_FILE) as f:
            return json.load(f).get("users", {})
    except:
        return {}


def log(event, msg):
    line = f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] [AUTH] [{event}] {msg}"
    with open(LOG_FILE, "a") as f:
        f.write(line + "\n")


class AuthHandler(BaseHTTPRequestHandler):


    def json_body(self):
        size = int(self.headers.get("Content-Length", 0))
        return json.loads(self.rfile.read(size)) if size else {}

    def reply(self, code, data):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def fail(self, msg, event="ERROR", code=401):
        log(event, msg)
        self.reply(code, {"error": msg})

    # -------- STEP 1: LOGIN --------
    def handle_login(self):
        data = self.json_body()
        user = load_users().get(data.get("username"))

        if not user or user["password"] != data.get("password"):
            return self.fail(f"user={data.get('username')} bad credentials", "LOGIN_FAIL")

        now = time.time()
        nonce = new_nonce()
        session_key = new_nonce()

        tgt = {
            "type": "TGT",
            "username": data["username"],
            **{k: user[k] for k in ["role", "department", "clearance", "location"]},
            "issued_at": now,
            "expires_at": now + TGT_TTL,
            "nonce": nonce,
            "session_key": session_key,
        }

        log("LOGIN_OK", f"user={data['username']} role={user['role']}")
        self.reply(200, {
            "tgt": make_ticket(tgt),
            "expires_at": tgt["expires_at"],
            "expires_in": TGT_TTL,
            "session_key": session_key
        })

    # -------- STEP 2: REQUEST SERVICE TICKET --------
    def handle_ticket(self):
        data = self.json_body()
        service = data.get("service", "resource_server")
        
        valid_services = ["HR", "FINANCE", "IT", "OPERATIONS"]
        if service.upper() not in valid_services:
            return self.fail(f"service='{service}' does not exist", "TICKET_FAIL", code=404)

        try:
            tgt = read_ticket(data.get("tgt", ""))
        except ValueError as e:
            return self.fail(f"service={service} {e}", "TICKET_FAIL")

        if tgt.get("type") != "TGT":
            return self.fail("Expected a TGT")

        if time.time() > tgt["expires_at"]:
            return self.fail(f"user={tgt['username']} expired", "TGT_EXPIRED")

        if tgt.get("role") != "Admin" and tgt.get("department").upper() != service.upper():
            return self.fail(f"user={tgt['username']} (Dept: {tgt['department']}) not authorized for service={service}", "TICKET_FORBIDDEN", code=403)

        now = time.time()
        ticket = {
            "type": "SERVICE_TICKET",
            "username": tgt["username"],
            **{k: tgt[k] for k in ["role", "department", "clearance", "location"]},
            "service": service,
            "issued_at": now,
            "expires_at": now + SERVICE_TTL,
            "nonce": new_nonce(),
            "session_key": new_nonce(),
        }

        log("TICKET_ISSUED", f"user={tgt['username']} service={service}")
        self.reply(200, {
            "service_ticket": make_ticket(ticket),
            "expires_in": SERVICE_TTL,
            "session_key": ticket["session_key"]
        })

    def do_POST(self):
        routes = {
            "/login": self.handle_login,
            "/request-ticket": self.handle_ticket
        }
        routes.get(urlparse(self.path).path, lambda: self.reply(404, {"error": "Not found"}))()


def run():
    log("STARTUP", "Auth Server running on port 8001")
    HTTPServer(("0.0.0.0", 8001), AuthHandler).serve_forever()


if __name__ == "__main__":
    run()