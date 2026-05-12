import json, time, os, sys, urllib.request
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from lib.crypto_utils import verify_service_ticket

PDP_URL = os.getenv("PDP_URL", "http://127.0.0.1:8002/evaluate")
LOG_FILE = os.path.join(os.path.dirname(os.path.dirname(__file__)), "logs", "resource.log")


# ---------- DATA ----------
RESOURCES = {
    "r001": {"id": "r001", "department": "HR", "classification": "public", "content": "Employee handbook"},
    "r005": {"id": "r005", "department": "HR", "classification": "confidential", "content": "Salary data"},
    "r006": {"id": "r006", "department": "HR", "classification": "secret", "content": "Executive Recruitment Strategy 2026"},
    "r007": {"id": "r007", "department": "HR", "classification": "public", "content": "Company Holiday Calendar"},

    "r002": {"id": "r002", "department": "Finance", "classification": "confidential", "content": "Q3 budget report"},
    "r008": {"id": "r008", "department": "Finance", "classification": "secret", "content": "Mergers and Acquisitions Drafts"},
    "r009": {"id": "r009", "department": "Finance", "classification": "public", "content": "Expense Reimbursement Form"},
    "r014": {"id": "r014", "department": "Finance", "classification": "secret", "content": "Payroll Encryption Keys"},

    "r003": {"id": "r003", "department": "IT", "classification": "secret", "content": "Infrastructure topology map"},
    "r010": {"id": "r010", "department": "IT", "classification": "confidential", "content": "Software License Keys"},
    "r011": {"id": "r011", "department": "IT", "classification": "public", "content": "IT Support Ticket Template"},

    "r004": {"id": "r004", "department": "Operations", "classification": "public", "content": "Office supply inventory"},
    "r012": {"id": "r012", "department": "Operations", "classification": "secret", "content": "Data Center Physical Security Blueprint"},
    "r013": {"id": "r013", "department": "Operations", "classification": "confidential", "content": "Supply Chain Vendor Contracts"},
    "r015": {"id": "r015", "department": "Operations", "classification": "public", "content": "Cafeteria Menu"},
}


# ---------- UTILS ----------
def log(event, msg):
    with open(LOG_FILE, "a") as f:
        f.write(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] [RESOURCE] [{event}] {msg}\n")


def ask_pdp(user, resource, action):
    try:
        req = urllib.request.Request(
            PDP_URL,
            data=json.dumps({
                "user_attrs": user,
                "resource_attrs": resource,
                "action": action
            }).encode(),
            headers={"Content-Type": "application/json"},
            method="POST"
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            return json.loads(r.read())
    except Exception as e:
        log("PDP_ERROR", str(e))
        return {"decision": "DENY", "reason": "PDP unreachable - fail-secure"}


# ---------- HANDLER ----------
class ResourceHandler(BaseHTTPRequestHandler):

    # ----- helpers -----
    def parse(self):
        u = urlparse(self.path)
        return u.path, u.path.split("/"), parse_qs(u.query)

    def body(self):
        size = int(self.headers.get("Content-Length", 0))
        return json.loads(self.rfile.read(size)) if size else {}

    def reply(self, code, data):
        out = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def fail(self, msg, code=401):
        level = "SUSPICIOUS" if any(x in msg.lower() for x in ["tampering", "replay"]) else "AUTH_FAIL"
        log(level, msg)
        self.reply(code, {"error": msg})
        return None

    def ticket(self):
        token = self.headers.get("X-Service-Ticket")
        auth = self.headers.get("X-Authenticator")

        if not token:
            return self.fail("Missing X-Service-Ticket header")
        if not auth:
            return self.fail("Missing X-Authenticator header (Required for Zero-Trust/Kerberos)")

        try:
            return verify_service_ticket(token, authenticator=auth)
        except ValueError as e:
            return self.fail(str(e))

    def env(self, query):
        return {
            "hour": int(query.get("env_hour", [time.localtime().tm_hour])[0]),
            "ip": self.client_address[0]
        }

    def same_dept(self, ticket, res_dept, rid=None):
        t_dept = ticket.get("service", "").upper()
        if res_dept.upper() != t_dept:
            msg = f"Ticket is for {t_dept}, but resource {rid or ''} is in {res_dept}"
            return self.fail(msg, 403)
        return True

    def allowed(self, t, res, action, env):
        user = {
            "username": t["username"],
            "role": t["role"],
            "department": t["department"],
            "clearance": t["clearance"],
            "location": t["location"],
            "requested_service": t.get("service", ""),
            "env_override": env
        }
        r = {k: res.get(k, "") for k in ["id", "department", "classification"]}

        decision = ask_pdp(user, r, action)
        log("AUTHZ", f"{t['username']} {action} {r['id']} -> {decision['decision']}")

        if decision["decision"] != "ALLOW":
            self.reply(403, {"error": "Forbidden", "reason": decision["reason"]})
            return False
        return True

    # Routes 
    def do_GET(self):
        path, parts, query = self.parse()

        t = self.ticket()
        if not t: return

        if path == "/resources":
            dept = t.get("service", "").upper()
            filtered = {k: v for k, v in RESOURCES.items() if v["department"].upper() == dept}
            return self.reply(200, {"resources": filtered})

        if len(parts) != 3 or parts[1] != "resource":
            return self.reply(404, {"error": "Not found"})

        rid = parts[2]
        res = RESOURCES.get(rid)
        if not res:
            return self.reply(404, {"error": f"Resource '{rid}' not found"})

        if not self.same_dept(t, res["department"], rid): return

        env = self.env(query)
        if not self.allowed(t, res, "read", env): return

        self.reply(200, {"resource": res})

    def do_POST(self):
        path, _, query = self.parse()
        if path != "/resource":
            return self.reply(404, {"error": "Not found"})

        t = self.ticket()
        if not t: return

        b = self.body()
        rid = b.get("id")
        if not rid:
            return self.reply(400, {"error": "Field 'id' required"})

        dept = b.get("department", t.get("service", ""))
        if dept.upper() != t.get("service", "").upper():
            return self.fail(f"Cannot create in {dept} with ticket for {t.get('service')}", 403)

        res = {"id": rid, "department": dept, "classification": b.get("classification", "public")}
        env = self.env(query)

        if not self.allowed(t, res, "write", env): return

        RESOURCES[rid] = {**res, "content": b.get("content", "")}
        log("CREATE", f"{t['username']} created {rid}")

        self.reply(201, {"message": f"Resource '{rid}' created", "resource": RESOURCES[rid]})

    def do_DELETE(self):
        _, parts, query = self.parse()

        if len(parts) != 3 or parts[1] != "resource":
            return self.reply(404, {"error": "Not found"})

        t = self.ticket()
        if not t: return

        rid = parts[2]
        res = RESOURCES.get(rid)
        if not res:
            return self.reply(404, {"error": f"Resource '{rid}' not found"})

        if not self.same_dept(t, res["department"], rid): return

        env = self.env(query)
        if not self.allowed(t, res, "delete", env): return

        del RESOURCES[rid]
        log("DELETE", f"{t['username']} deleted {rid}")

        self.reply(200, {"message": f"Resource '{rid}' deleted"})


# ---------- SERVER ----------
def run():
    log("STARTUP", "Resource Server running on port 8003")
    HTTPServer(("0.0.0.0", 8003), ResourceHandler).serve_forever()


if __name__ == "__main__":
    run()