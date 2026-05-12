import threading
import time
import sys
import json
import base64
import urllib.request
import urllib.error
import os
from auth_service import auth_server
from pdp_service import pdp_server
from resource_service import resource_server


from lib.crypto_utils import make_authenticator


AUTH = os.getenv("AUTH_URL", "http://127.0.0.1:8001")
PDP  = os.getenv("PDP_URL",  "http://127.0.0.1:8002")
RES  = os.getenv("RES_URL",  "http://127.0.0.1:8003")

# --- UI Colors ---
C_BOLD = "\033[1m"
C_GREEN = "\033[32m"
C_BLUE = "\033[34m"
C_YELLOW = "\033[33m"
C_RED = "\033[31m"
C_CYAN = "\033[36m"
C_END = "\033[0m"

def print_header(msg):
    print(f"\n{C_BOLD}{C_BLUE}--- [{msg}] ---{C_END}")

def print_success(msg):
    print(f"  {C_GREEN}[SUCCESS]{C_END} {msg}")

def print_error(msg):
    print(f"  {C_RED}[ERROR]{C_END} {msg}")

def print_info(msg):
    print(f"  {C_CYAN}[*]{C_END} {msg}")


# --- HTTP helpers ---

def post(url, body, headers=None):
    data = json.dumps(body).encode()
    all_headers = {"Content-Type": "application/json"}
    if headers:
        all_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=all_headers, method="POST")
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        try: return e.code, json.loads(e.read())
        except: return e.code, {"error": str(e)}
    except Exception as e:
        return 500, {"error": str(e)}

def get(url, ticket, authenticator):
    headers = {"X-Service-Ticket": ticket, "X-Authenticator": authenticator}
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        try: return e.code, json.loads(e.read())
        except: return e.code, {"error": str(e)}
    except Exception as e:
        return 500, {"error": str(e)}

def delete(url, ticket, authenticator):
    headers = {"X-Service-Ticket": ticket, "X-Authenticator": authenticator}
    req = urllib.request.Request(url, headers=headers, method="DELETE")
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        try: return e.code, json.loads(e.read())
        except: return e.code, {"error": str(e)}
    except Exception as e:
        return 500, {"error": str(e)}

def start_server(module, name):
    t = threading.Thread(target=module.run, name=name, daemon=True)
    t.start()


def main_menu():
    print("\n--- SecureCorp Zero-Trust IAM ---")

    while True:
        print_header("Step 1: Identity Authentication")
        user = input(f"{C_BOLD}enter username:{C_END} ").strip()
        if not user: break
        pw = input(f"{C_BOLD}enter password for '{user}':{C_END} ").strip()
        
        code, resp = post(f"{AUTH}/login", {"username": user, "password": pw})
        if code != 200:
            print_error(f"Login failed: {resp.get('error')}")
            continue
        
        tgt = resp["tgt"]
        expiry = time.strftime('%H:%M:%S', time.localtime(resp["expires_at"]))
        print_success(f"KDC issued TGT (Valid until {expiry}): {tgt}")
        
        print_header("Step 2: Service Ticket Request")
        print(f"  Available Services: {C_YELLOW}HR, Finance, IT, Operations{C_END}")
        service = input(f"{C_BOLD}Enter department service name:{C_END} ").strip().upper() or "HR"
        
        code, resp = post(f"{AUTH}/request-ticket", {"tgt": tgt, "service": service})
        if code != 200:
            print_error(f"Ticket request failed: {resp.get('error')}")
            continue
        
        svc_ticket = resp["service_ticket"]
        session_key = resp["session_key"]
        print_success(f"KDC issued Service Ticket for '{C_YELLOW}{service}{C_END}': {svc_ticket}")
        
        # Note: We generate a fresh authenticator for every request to prevent replay attacks
        def get_fresh_auth():
            auth = make_authenticator(user, session_key)
            print_info(f"Created fresh Authenticator: {auth}")
            return auth

        print_header("Step 3: Resource Access")
        
        # Call the new /resources endpoint
        code, resp = get(f"{RES}/resources", svc_ticket, get_fresh_auth())
        
        if code == 200:
            resources = resp.get("resources", {})
            print(f"Available Resources ({C_YELLOW}Department: {service}{C_END}):")
            if not resources:
                print(f"  {C_YELLOW}(No resources found for this department){C_END}")
            for rid, info in resources.items():
                print(f"  - {C_BOLD}{rid}{C_END} : {info.get('content', 'No description')}")
        else:
            print_error(f"Failed to fetch resources: {resp.get('error')}")
            resources = {}
        
        resource = input(f"\n{C_BOLD}Enter Resource ID:{C_END} ").strip()
        if not resource: continue

        exists = resource in resources
        if exists:
            prompt = f"Action ({C_CYAN}GET/DELETE{C_END}): "
            valid_actions = ["GET", "DELETE"]
            default_action = "GET"
        else:
            print_info(f"Resource '{resource}' not found in current view. POST (create) possible.")
            prompt = f"Action ({C_CYAN}POST{C_END}): "
            valid_actions = ["POST"]
            default_action = "POST"

        action = input(prompt).strip().upper() or default_action
        
        if action not in valid_actions:
            print_error(f"Invalid action '{action}' for this resource state.")
            continue
        
        if action == "DELETE":
            code, resp = delete(f"{RES}/resource/{resource}", svc_ticket, get_fresh_auth())
        elif action == "POST":
            content = input("Enter content for the resource: ").strip()
            body = {"id": resource, "content": content}
            code, resp = post(f"{RES}/resource", body, headers={"X-Service-Ticket": svc_ticket, "X-Authenticator": get_fresh_auth()})
        else:
            code, resp = get(f"{RES}/resource/{resource}", svc_ticket, get_fresh_auth())
        
        color = C_GREEN if 200 <= code < 300 else C_RED
        print(f"\n{C_BOLD}Final Result:{C_END} {color}HTTP {code}{C_END}")
        print(f"{C_BOLD}Response:{C_END} {json.dumps(resp, indent=2)}")
        break


if __name__ == "__main__":
    if os.getenv("SKIP_SERVERS") != "true":
        print("[*] Starting servers...")
        start_server(auth_server, "AuthServer")
        start_server(pdp_server, "PDPServer")
        start_server(resource_server, "ResourceServer")
        time.sleep(1)
    
    try:
        main_menu()
    except KeyboardInterrupt:
        print("\nExiting...")
