import json, time, os
from http.server import HTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse

POLICY_FILE = os.path.join(os.path.dirname(__file__), "policies.json")
LOG_FILE = os.path.join(os.path.dirname(os.path.dirname(__file__)), "logs", "pdp.log")

# ---------- UTILS ----------
def log(event, msg):
    line = f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] [PDP] [{event}] {msg}"
    with open(LOG_FILE, "a") as f:
        f.write(line + "\n")


def load_config():
    try:
        with open(POLICY_FILE) as f:
            return json.load(f)
    except Exception as e:
        log("WARN", f"config load failed: {e}")
        return {"rbac_data": {"roles": {}, "hierarchy": {}}, "clearance_levels": [], "policies": []}


def get_perms(role, rbac_data):
    roles = rbac_data.get("roles", {})
    hierarchy = rbac_data.get("hierarchy", {})
    
    perms = set(roles.get(role, []))
    for parent in hierarchy.get(role, []):
        perms.update(roles.get(parent, []))
    return perms


def get_attr(ctx, path):
    if "." not in path:
        return ctx.get(path)
    group, _, key = path.partition(".")
    obj = ctx.get(group)
    if isinstance(obj, dict):
        return obj.get(key)
    return None


def match_policy(policy, ctx, config):
    cond = policy.get("condition", {})
    levels = config.get("clearance_levels", [])
    
    for path, target in cond.items():
        val = get_attr(ctx, path)
        
        if isinstance(target, dict):
            if "$ne" in target:
                if val == target["$ne"]: return False
            if "$ne_attr" in target:
                other = get_attr(ctx, target["$ne_attr"])
                # If both exist and match, then "not equal" is false
                if val and other and str(val).upper() == str(other).upper(): return False
            if "$lt_clearance" in target:
                other = get_attr(ctx, target["$lt_clearance"])
                try:
                    u_idx = levels.index(val or "public")
                    r_idx = levels.index(other or "public")
                    if u_idx >= r_idx: return False
                except: return False
            if "$outside_range" in target:
                low, high = target["$outside_range"]
                try:
                    if int(val) < low or int(val) > high: return True
                    else: return False
                except: return False
        else:
            if val != target:
                return False
    return True


# ---------- CORE LOGIC ----------
def check_rbac(user, action, config):
    role = user.get("role", "")
    ok = action in get_perms(role, config.get("rbac_data", {}))
    return ok, f"RBAC: role '{role}' {'permits' if ok else 'denies'} '{action}'"


def check_abac(user, resource, action, config):
    ctx = {
        "user": user,
        "resource": resource,
        "action": action,
        "env": user.get("env_override", {}),
    }

    policies = config.get("policies", [])
    for p in policies:
        if match_policy(p, ctx, config):
            effect = p.get("effect", "deny")
            log("POLICY_MATCH", f"{p.get('name')} -> {effect}")
            if effect == "deny":
                return False, f"ABAC: {p.get('description', p.get('name'))}"
            else:
                return True, f"ABAC: {p.get('name')} allowed"

    return True, "ABAC: passed (default allow)"


def evaluate(user, resource, action):
    config = load_config()

    ok, reason = check_rbac(user, action, config)
    if not ok:
        log("DENY", f"{user.get('username')} {action} - {reason}")
        return {"decision": "DENY", "reason": reason}

    ok, reason2 = check_abac(user, resource, action, config)
    if not ok:
        log("DENY", f"{user.get('username')} {action} - {reason2}")
        return {"decision": "DENY", "reason": reason2}

    log("ALLOW", f"{user.get('username')} {action}")
    return {"decision": "ALLOW", "reason": f"{reason}; {reason2}"}


# ---------- HTTP HANDLER ----------
class PDPHandler(BaseHTTPRequestHandler):

    def log_message(self, *_):
        pass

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

    def do_POST(self):
        if urlparse(self.path).path == "/evaluate":
            b = self.body()
            self.reply(200, evaluate(
                b.get("user_attrs", {}),
                b.get("resource_attrs", {}),
                b.get("action", "read")
            ))
        else:
            self.reply(404, {"error": "Not found"})

    def do_GET(self):
        if urlparse(self.path).path == "/policies":
            self.reply(200, load_config())
        else:
            self.reply(404, {"error": "Not found"})


def run():
    log("STARTUP", "PDP running on port 8002")
    HTTPServer(("0.0.0.0", 8002), PDPHandler).serve_forever()


if __name__ == "__main__":
    run()