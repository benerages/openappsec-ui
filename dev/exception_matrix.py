"""Check how the open-appsec agent applies v1beta1 exceptions (see docs/agent-behavior.md).

Needs the dev stack (dev/compose.yaml) running in prevent-learn mode. For each
case it writes dev/policy/local_policy.yaml, waits for "Policy Loaded
Successfully", sends an SQL injection twice and prints the HTTP codes and the
securityAction/waapOverride of the resulting events. Restores the base policy
at the end. Usage: python3 dev/exception_matrix.py [label filter]
"""
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = HERE / "policy.base.yaml"
POL = HERE / "policy" / "local_policy.yaml"
ATTACK = "http://127.0.0.1:18080/search?id=1'%20OR%201=1--"

def logs():
    out = subprocess.run(["docker", "logs", "openappsec-agent"], capture_output=True, text=True)
    return (out.stdout + out.stderr).splitlines()

def loaded_count():
    return sum('Policy Loaded Successfully' in l for l in logs())

def web_events():
    ev = []
    for l in logs():
        if '"Web Request"' in l:
            try: ev.append(json.loads(l))
            except ValueError: pass
    return ev

def request(host="app.example.com"):
    req = urllib.request.Request(ATTACK, headers={"Host": host})
    try:
        return urllib.request.urlopen(req, timeout=10).status
    except urllib.error.HTTPError as e:
        return e.code

def apply(exc_yaml, ref_host="app.example.com"):
    base = open(BASE).read()
    if exc_yaml:
        marker = f'    - host: "{ref_host}"\n' if ref_host != "Any" else None
        text = base
        if ref_host == "Any":
            text = text.replace("  default:\n    mode: prevent-learn\n", "  default:\n    mode: prevent-learn\n    exceptions: [x1]\n")
        else:
            text = text.replace(marker, marker + "      exceptions: [x1]\n")
        text += "\nexceptions:\n  - name: x1\n" + exc_yaml
    else:
        text = base
    before = loaded_count()
    open(POL, "w").write(text)
    t0 = time.time()
    while loaded_count() <= before:
        if time.time() - t0 > 120:
            return False
        time.sleep(2)
    time.sleep(3)
    return True

def run(label, exc_yaml, ref_host="app.example.com"):
    ok = apply(exc_yaml, ref_host)
    n = len(web_events())
    codes = [request() for _ in range(2)]
    time.sleep(4)
    evs = web_events()[n:]
    acts = sorted({(e["eventData"].get("securityAction"), e["eventData"].get("waapOverride")) for e in evs})
    print(f"{label:45s} loaded={ok} codes={codes} events={len(evs)} {acts}", flush=True)

cases = [
 ("baseline (no exception)", None),
 ("url exact /search", "    action: accept\n    url:\n      - /search\n"),
 ("url regex ^/search$", "    action: accept\n    url:\n      - ^/search$\n"),
 ("url partial /sea", "    action: accept\n    url:\n      - /sea\n"),
 ("hostName exact", "    action: accept\n    hostName:\n      - app.example.com\n"),
 ("hostName regex ^app\\.example\\.com$", "    action: accept\n    hostName:\n      - '^app\\.example\\.com$'\n"),
 ("hostName partial app.exam", "    action: accept\n    hostName:\n      - app.exam\n"),
 ("paramName exact id", "    action: accept\n    paramName:\n      - id\n"),
 ("paramName regex ^id$", "    action: accept\n    paramName:\n      - ^id$\n"),
 ("paramName partial i", "    action: accept\n    paramName:\n      - i\n"),
 ("paramValue exact sample", "    action: accept\n    paramValue:\n      - \"1' or 1=1--\"\n"),
 ("paramValue raw value", "    action: accept\n    paramValue:\n      - \"1' OR 1=1--\"\n"),
 ("paramValue regex escaped", "    action: accept\n    paramValue:\n      - \"^1' or 1=1\\\\-\\\\-$\"\n"),
 ("paramValue partial or", "    action: accept\n    paramValue:\n      - \"or 1\"\n"),
 ("sourceIp exact gateway", "    action: accept\n    sourceIp:\n      - SRCIP\n"),
 ("sourceIp cidr /16", "    action: accept\n    sourceIp:\n      - SRCNET\n"),
 ("protectionName 'SQL Injection'", "    action: accept\n    protectionName:\n      - SQL Injection\n"),
 ("url exact + paramName exact (AND?)", "    action: accept\n    url:\n      - /search\n    paramName:\n      - id\n"),
 ("url exact + paramName mismatch (AND?)", "    action: accept\n    url:\n      - /search\n    paramName:\n      - zzz\n"),
 ("suppressLog url exact", "    action: suppressLog\n    url:\n      - /search\n"),
 ("default rule (Any) url exact", "    action: accept\n    url:\n      - /search\n", "Any"),
]
src = None
for case in cases:
    label, exc = case[0], case[1]
    ref = case[2] if len(case) > 2 else "app.example.com"
    if exc and "SRCIP" in exc or exc and "SRCNET" in exc:
        if src is None:
            src = web_events()[-1]["eventData"]["sourceIP"]
        net = ".".join(src.split(".")[:2]) + ".0.0/16"
        exc = exc.replace("SRCIP", src).replace("SRCNET", net)
    if len(sys.argv) > 1 and sys.argv[1] not in label:
        continue
    run(label, exc, ref)
apply(None)
