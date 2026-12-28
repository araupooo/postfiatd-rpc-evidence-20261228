#!/usr/bin/env python3
"""Synthetic decision model of the postfiatd RPC dispatch layer.

Stdlib only. This does NOT execute postfiatd and includes no upstream code.
It models the branch structure read at the pinned commit: handler-table
lookup by API version, roleRequired, requestRole (admin nets, admin
credentials, secure gateway), isUnlimited, fillHandler gate order,
conditionMet gates, doCommand outcomes, and Forwarded/X-Forwarded-For
extraction. Network, ledger, job-queue and handler bodies are inputs.
"""
import hashlib, ipaddress, json, re, sys

# Handler table summary counted from the pinned source: 72 array entries
# plus the ledger and version handlers added separately.
TABLE = {"total": 74, "user": 51, "admin": 23, "no_condition": 63,
         "needs_current_ledger": 8, "needs_network_connection": 2,
         "needs_closed_ledger": 1}
# Representative entries: name -> (role, condition, min_api, max_api).
# Defaults in the source are min=1, max=3 (apiMaximumValidVersion).
HANDLERS = {
    "account_info": ("USER", "NO_CONDITION", 1, 3),
    "blacklist": ("ADMIN", "NO_CONDITION", 1, 3),
    "fee": ("USER", "NEEDS_CURRENT_LEDGER", 1, 3),
    "ledger": ("USER", "NO_CONDITION", 1, 3),
    "ledger_accept": ("ADMIN", "NEEDS_CURRENT_LEDGER", 1, 3),
    "ledger_closed": ("USER", "NEEDS_CLOSED_LEDGER", 1, 3),
    "ledger_header": ("USER", "NO_CONDITION", 1, 1),
    "stop": ("ADMIN", "NO_CONDITION", 1, 3),
    "submit": ("USER", "NEEDS_CURRENT_LEDGER", 1, 3),
    "tx": ("USER", "NEEDS_NETWORK_CONNECTION", 1, 3),
    "tx_history": ("USER", "NO_CONDITION", 1, 1),
    "version": ("USER", "NO_CONDITION", 1, 3),
    "wallet_propose": ("ADMIN", "NO_CONDITION", 1, 3),
}
MAX_JOB_QUEUE_CLIENTS = 500

def get_handler(version, beta, name):
    if version < 1 or version > (3 if beta else 2):
        return None
    h = HANDLERS.get(name)
    if h is None or not (h[2] <= version <= h[3]):
        return None
    return h

def role_required(version, beta, name):
    h = get_handler(version, beta, name)
    return "FORBID" if h is None else h[0]

def ip_allowed(addr, nets):
    ip = ipaddress.ip_address(addr)
    return any(ip in ipaddress.ip_network(n) for n in nets
               if ipaddress.ip_network(n).version == ip.version)

def password_ok(port, params):
    required = bool(port.get("admin_user") or port.get("admin_password"))
    if not required:
        return True
    return (isinstance(params.get("admin_password"), str)
            and params["admin_password"] == port.get("admin_password", "")
            and isinstance(params.get("admin_user"), str)
            and params["admin_user"] == port.get("admin_user", ""))

def is_admin(port, params, addr):
    return ip_allowed(addr, port.get("admin_nets", [])) and password_ok(port, params)

def request_role(required, port, params, addr, user):
    if is_admin(port, params, addr):
        return "ADMIN"
    if required == "ADMIN":
        return "FORBID"
    if ip_allowed(addr, port.get("secure_gateway_nets", [])):
        return "IDENTIFIED" if user else "PROXY"
    return "GUEST"

def is_unlimited(role):
    return role in ("ADMIN", "IDENTIFIED")

def inbound_endpoint(role):
    if is_unlimited(role):
        return "unlimited"
    return "inbound-proxy" if role == "PROXY" else "inbound"

def condition_met(condition, api, amendment=False, unl=False, mode="SYNCING",
                  standalone=False, validated_age_min=0, current=100,
                  valid=100, closed=True):
    # Every gate tests condition != NO_CONDITION, not the specific bit.
    if condition == "NO_CONDITION":
        return "rpcSUCCESS"
    if amendment:
        return "rpcAMENDMENT_BLOCKED"
    if unl:
        return "rpcEXPIRED_VALIDATOR_LIST"
    if mode in ("DISCONNECTED", "CONNECTED"):  # below SYNCING
        return "rpcNO_NETWORK" if api == 1 else "rpcNOT_SYNCED"
    if not standalone:
        if validated_age_min > 2:
            return "rpcNO_CURRENT" if api == 1 else "rpcNOT_SYNCED"
        if current + 10 < valid:
            return "rpcNO_CURRENT" if api == 1 else "rpcNOT_SYNCED"
    if not closed:
        return "rpcNO_CLOSED" if api == 1 else "rpcNOT_SYNCED"
    return "rpcSUCCESS"

def fill_handler(params, role="GUEST", api=1, beta=False, jobs=0, **cond):
    if not is_unlimited(role) and jobs > MAX_JOB_QUEUE_CLIENTS:
        return "rpcTOO_BUSY"
    if "command" not in params and "method" not in params:
        return "rpcCOMMAND_MISSING"
    if ("command" in params and "method" in params
            and params["command"] != params["method"]):
        return "rpcUNKNOWN_COMMAND"
    name = params.get("command", params.get("method"))
    h = get_handler(api, beta, name)
    if h is None:
        return "rpcUNKNOWN_COMMAND"
    if h[0] == "ADMIN" and role != "ADMIN":
        return "rpcNO_PERMISSION"
    return condition_met(h[1], api, **cond)

def do_command(params, method_present=True, raises=False, load="feeReferenceRPC", **kw):
    err = fill_handler(params, **kw)
    if err != "rpcSUCCESS":
        return (err, load)
    if not method_present:
        return ("rpcUNKNOWN_COMMAND", load)
    if raises:
        return ("rpcINTERNAL",
                "feeExceptionRPC" if load == "feeReferenceRPC" else load)
    return ("rpcSUCCESS", load)

def extract_ip(field):
    s = field.strip()
    if not s:
        return ""
    if s.startswith('"'):
        if len(s) < 2 or not s.endswith('"'):
            return ""
        s = s[1:-1].strip()
        if not s:
            return ""
    if s.startswith("["):
        m = re.match(r"\[([0-9A-Fa-f:. ]+)\]", s)
        if not m:
            return ""
        s = m.group(1).strip()
        if not s:
            return ""
    if re.match(r"^[0-9A-Fa-f ]*:", s):  # IPv6: no appended port handling
        return s
    return s.split(":")[0]

def forwarded_for(headers):
    if "Forwarded" in headers:
        m = re.search(r"for=", headers["Forwarded"], re.IGNORECASE)
        if not m:
            return ""
        rest = headers["Forwarded"][m.end():]
        end = min([i for i in (rest.find(","), rest.find(";")) if i >= 0],
                  default=len(rest))
        return extract_ip(rest[:end])
    if "X-Forwarded-For" in headers:
        return extract_ip(headers["X-Forwarded-For"].split(",")[0])
    return ""

PORT = {"admin_nets": ["10.0.0.0/8"], "secure_gateway_nets": ["192.168.0.0/16"]}
PORT_PW = dict(PORT, admin_user="root", admin_password="s3cret")

CHECKS = []
def check(name, got, want):
    CHECKS.append({"name": name, "got": got, "want": want, "pass": got == want})

# Table summary and version-gated lookup.
check("table-total", TABLE["total"], 74)
check("table-role-split", TABLE["user"] + TABLE["admin"], 74)
check("table-condition-split",
      TABLE["no_condition"] + TABLE["needs_current_ledger"]
      + TABLE["needs_network_connection"] + TABLE["needs_closed_ledger"], 74)
check("lookup-v1", get_handler(1, False, "account_info")[0], "USER")
check("lookup-v3-no-beta", get_handler(3, False, "account_info"), None)
check("lookup-v3-beta", get_handler(3, True, "account_info")[0], "USER")
check("lookup-v4-beta", get_handler(4, True, "account_info"), None)
check("lookup-ledger-header-v2", get_handler(2, False, "ledger_header"), None)
check("lookup-unknown", get_handler(1, False, "no_such_method"), None)
check("role-required-unknown-forbid", role_required(1, False, "nope"), "FORBID")
check("role-required-version-gated-forbid",
      role_required(2, False, "ledger_header"), "FORBID")

# requestRole precedence.
check("role-admin-net", request_role("USER", PORT, {}, "10.1.2.3", ""), "ADMIN")
check("role-admin-required-outside",
      request_role("ADMIN", PORT, {}, "8.8.8.8", ""), "FORBID")
check("role-gateway-identified",
      request_role("USER", PORT, {}, "192.168.1.5", "alice"), "IDENTIFIED")
check("role-gateway-proxy",
      request_role("USER", PORT, {}, "192.168.1.5", ""), "PROXY")
check("role-guest", request_role("USER", PORT, {}, "8.8.8.8", ""), "GUEST")
check("pw-correct", request_role("ADMIN", PORT_PW,
      {"admin_user": "root", "admin_password": "s3cret"}, "10.1.2.3", ""), "ADMIN")
check("pw-wrong-forbids-admin", request_role("ADMIN", PORT_PW,
      {"admin_user": "root", "admin_password": "bad"}, "10.1.2.3", ""), "FORBID")
check("pw-nonstring", password_ok(PORT_PW,
      {"admin_user": "root", "admin_password": 7}), False)
check("ip-v4-in-net", ip_allowed("10.255.0.1", ["10.0.0.0/8"]), True)
check("ip-v6-in-net", ip_allowed("fd00::1", ["fd00::/8"]), True)
check("unlimited-admin", is_unlimited("ADMIN"), True)
check("unlimited-identified", is_unlimited("IDENTIFIED"), True)
check("endpoint-proxy", inbound_endpoint("PROXY"), "inbound-proxy")

# fillHandler gate order.
check("fill-too-busy-first", fill_handler({}, jobs=501), "rpcTOO_BUSY")
check("fill-busy-boundary-500",
      fill_handler({"command": "ping" if False else "account_info"}, jobs=500),
      "rpcSUCCESS")
check("fill-unlimited-skips-busy",
      fill_handler({"command": "account_info"}, role="IDENTIFIED", jobs=9999),
      "rpcSUCCESS")
check("fill-missing", fill_handler({}), "rpcCOMMAND_MISSING")
check("fill-mismatch",
      fill_handler({"command": "account_info", "method": "fee"}),
      "rpcUNKNOWN_COMMAND")
check("fill-equal-command-method",
      fill_handler({"command": "account_info", "method": "account_info"}),
      "rpcSUCCESS")
check("fill-unknown", fill_handler({"command": "nope"}), "rpcUNKNOWN_COMMAND")
check("fill-admin-no-permission",
      fill_handler({"command": "stop"}, role="IDENTIFIED"), "rpcNO_PERMISSION")
check("fill-admin-ok",
      fill_handler({"command": "stop"}, role="ADMIN"), "rpcSUCCESS")
check("fill-permission-before-condition",
      fill_handler({"command": "ledger_accept"}, role="GUEST", amendment=True),
      "rpcNO_PERMISSION")

# conditionMet gates (any non-zero condition triggers every gate).
check("cond-none-ignores-state",
      condition_met("NO_CONDITION", 1, amendment=True, mode="DISCONNECTED",
                    closed=False), "rpcSUCCESS")
check("cond-amendment-first",
      condition_met("NEEDS_CLOSED_LEDGER", 2, amendment=True, unl=True),
      "rpcAMENDMENT_BLOCKED")
check("cond-unl", condition_met("NEEDS_CURRENT_LEDGER", 2, unl=True),
      "rpcEXPIRED_VALIDATOR_LIST")
check("cond-mode-v1", condition_met("NEEDS_NETWORK_CONNECTION", 1,
      mode="CONNECTED"), "rpcNO_NETWORK")
check("cond-mode-v2", condition_met("NEEDS_NETWORK_CONNECTION", 2,
      mode="CONNECTED"), "rpcNOT_SYNCED")
check("cond-age-v1", condition_met("NEEDS_CURRENT_LEDGER", 1,
      validated_age_min=3), "rpcNO_CURRENT")
check("cond-age-boundary", condition_met("NEEDS_CURRENT_LEDGER", 1,
      validated_age_min=2), "rpcSUCCESS")
check("cond-lag", condition_met("NEEDS_CURRENT_LEDGER", 2, current=89, valid=100),
      "rpcNOT_SYNCED")
check("cond-lag-boundary", condition_met("NEEDS_CURRENT_LEDGER", 2,
      current=90, valid=100), "rpcSUCCESS")
check("cond-standalone-skips-age-lag",
      condition_met("NEEDS_CURRENT_LEDGER", 1, standalone=True,
                    validated_age_min=99, current=0, valid=100), "rpcSUCCESS")
check("cond-closed-v1", condition_met("NEEDS_CLOSED_LEDGER", 1, closed=False),
      "rpcNO_CLOSED")
check("cond-closed-v2", condition_met("NEEDS_CLOSED_LEDGER", 2, closed=False),
      "rpcNOT_SYNCED")
check("cond-bit-not-specific",
      condition_met("NEEDS_NETWORK_CONNECTION", 1, closed=False), "rpcNO_CLOSED")

# doCommand outcomes.
check("do-success", do_command({"command": "account_info"}),
      ("rpcSUCCESS", "feeReferenceRPC"))
check("do-null-method", do_command({"command": "account_info"},
      method_present=False), ("rpcUNKNOWN_COMMAND", "feeReferenceRPC"))
check("do-exception", do_command({"command": "account_info"}, raises=True),
      ("rpcINTERNAL", "feeExceptionRPC"))
check("do-exception-other-load", do_command({"command": "account_info"},
      raises=True, load="feeMediumRPC"), ("rpcINTERNAL", "feeMediumRPC"))

# Forwarded / X-Forwarded-For extraction.
check("fwd-basic", forwarded_for({"Forwarded": "for=203.0.113.7;proto=https"}),
      "203.0.113.7")
check("fwd-quoted-port", forwarded_for({"Forwarded": 'for="203.0.113.7:8443"'}),
      "203.0.113.7")
check("fwd-ipv6-bracket", forwarded_for({"Forwarded": "for=[2001:db8::1]"}),
      "2001:db8::1")
check("fwd-precedence", forwarded_for(
      {"Forwarded": "for=203.0.113.7", "X-Forwarded-For": "198.51.100.9"}),
      "203.0.113.7")
check("xff-first-entry", forwarded_for(
      {"X-Forwarded-For": "198.51.100.9, 10.0.0.1"}), "198.51.100.9")

def main():
    passed = sum(1 for c in CHECKS if c["pass"])
    payload = {"model": "synthetic-rpc-dispatch",
               "executes_postfiatd": False,
               "table": TABLE, "checks": CHECKS,
               "passed": passed, "total": len(CHECKS)}
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    digest = hashlib.sha256(text.encode()).hexdigest()
    if len(sys.argv) > 1:
        with open(sys.argv[1], "w") as f:
            f.write(text)
    for c in CHECKS:
        print(("PASS " if c["pass"] else "FAIL ") + c["name"])
    print(f"passed {passed}/{len(CHECKS)}")
    print(f"sha256 {digest}")
    print("synthetic model; does not execute postfiatd")
    return 0 if passed == len(CHECKS) else 1

if __name__ == "__main__":
    sys.exit(main())
