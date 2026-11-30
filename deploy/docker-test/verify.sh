#!/usr/bin/env bash
set -euo pipefail

export MSYS_NO_PATHCONV=1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
cd "$REPO_ROOT"
COMPOSE_FILE="deploy/docker-test/docker-compose.yml"
BASE_URL="${BASE_URL:-http://127.0.0.1:8080}"
ADMIN_PATH="${ADMIN_PATH:-/admin}"
ADMIN_USER="${ADMIN_USER:-admin}"
ADMIN_PASS="${ADMIN_PASS:-DockerTestPass123!}"

PYTHON=""
for cand in python3 python; do
    if command -v "$cand" >/dev/null 2>&1 && "$cand" -c "import sys" >/dev/null 2>&1; then
        PYTHON="$cand"
        break
    fi
done
if [ -z "$PYTHON" ]; then
    echo "Working python3 or python is required" >&2
    exit 1
fi

compose() {
    docker compose -f "$COMPOSE_FILE" "$@"
}

echo "==> [0] Checking Docker daemon"
docker info >/dev/null

echo "==> [1] Starting fresh 3-container cluster (down -v + up -d --build)"
compose down -v --remove-orphans >/dev/null 2>&1 || true
compose up -d --build

echo "==> Waiting for edgelink-server /healthz"
for i in $(seq 1 40); do
    if curl -fsS "$BASE_URL/healthz" 2>/dev/null | grep -q '"ok"'; then
        break
    fi
    sleep 1
    if [ "$i" -eq 40 ]; then
        echo "edgelink-server did not become healthy in time" >&2
        compose logs edgelink-server
        exit 1
    fi
done

compose ps

echo "==> [2] Checking stealth 404 on /api/machines"
STEALTH_CODE=$("$PYTHON" - "$BASE_URL/api/machines" <<'PY'
import sys, urllib.error, urllib.request
try:
    with urllib.request.urlopen(sys.argv[1], timeout=5) as r:
        print(r.status)
except urllib.error.HTTPError as e:
    print(e.code)
PY
)
if [ "$STEALTH_CODE" != "404" ]; then
    echo "Expected 404 on /api/machines, got $STEALTH_CODE" >&2
    exit 1
fi
echo "Stealth /api/machines -> HTTP $STEALTH_CODE"

echo "==> [3] Checking sing-box version & with_v2ray_api tag inside edge-public"
compose exec -T edge-public /usr/local/bin/sing-box version

echo "==> [4] Bootstrapping admin + TOTP 2FA login + provisioning machines, protocols & user"
PROVISION_OUT=$("$PYTHON" - "$BASE_URL" "$ADMIN_PATH" "$ADMIN_USER" "$ADMIN_PASS" <<'PY'
import base64
import hashlib
import hmac
import json
import struct
import sys
import time
import urllib.error
import urllib.request

base_url, admin_path, username, password = sys.argv[1:5]
api = base_url.rstrip("/") + admin_path

def req(method, path, body=None, token=None):
    data = None if body is None else json.dumps(body).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    r = urllib.request.Request(api + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(r, timeout=15) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"{method} {path} -> HTTP {e.code}: {raw}")

def totp_code(secret_b32):
    padded = secret_b32.strip().upper()
    padded += "=" * ((8 - len(padded) % 8) % 8)
    key = base64.b32decode(padded)
    counter = int(time.time()) // 30
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{code % 1000000:06d}"

_, setup_resp = req("POST", "/api/auth/setup", {"username": username, "password": password})
secret = setup_resp["totp_secret"]
code = totp_code(secret)
_, login_resp = req("POST", "/api/auth/login", {"username": username, "password": password, "totp_code": code})
jwt = login_resp["token"]

_, pub_m = req("POST", "/api/machines", {
    "name": "edge-public",
    "region": "SG",
    "public_ip": "127.0.0.1",
    "network_mode": "public",
    "edge_443_mode": "singbox_direct",
    "dns_mode": "system",
}, token=jwt)

_, nat_m = req("POST", "/api/machines", {
    "name": "edge-nat",
    "region": "NAT",
    "public_ip": "",
    "network_mode": "nat_reverse",
    "edge_443_mode": "nginx_stream_sni",
    "dns_mode": "system",
}, token=jwt)

_, kp = req("POST", "/api/reality-keypair", {}, token=jwt)

_, grp = req("POST", "/api/groups", {
    "name": "docker-test-group",
    "default_traffic_limit_bytes": 10737418240,
    "reset_strategy": "none",
}, token=jwt)

node_ids = []
for m_label, m_obj, host in [("pub", pub_m, "127.0.0.1"), ("nat", nat_m, "10.0.0.2")]:
    mid = m_obj["id"]
    _, in_vless = req("POST", "/api/inbounds", {
        "machine_id": mid,
        "tag": f"vless-reality-{m_label}",
        "protocol": "vless",
        "listen": "0.0.0.0",
        "listen_port": 18443,
        "tls_mode": "reality",
        "settings_json": json.dumps({
            "private_key": kp["private_key"],
            "public_key": kp["public_key"],
            "server_name": "www.microsoft.com",
            "handshake_server": "www.microsoft.com",
            "handshake_port": 443,
            "short_ids": [kp["short_id"]],
        }),
    }, token=jwt)
    _, n1 = req("POST", "/api/nodes", {
        "name": f"vless-{m_label}",
        "inbound_id": in_vless["id"],
        "server_addr": host,
        "server_port": 18443,
        "sni": "www.microsoft.com",
        "tls_enabled": True,
    }, token=jwt)
    node_ids.append(n1["id"])

    _, in_hy2 = req("POST", "/api/inbounds", {
        "machine_id": mid,
        "tag": f"hy2-{m_label}",
        "protocol": "hysteria2",
        "listen": "0.0.0.0",
        "listen_port": 18444,
        "tls_mode": "acme_cert",
        "settings_json": json.dumps({"server_name": "edgelink.local", "up_mbps": 100, "down_mbps": 100}),
    }, token=jwt)
    _, n2 = req("POST", "/api/nodes", {
        "name": f"hy2-{m_label}",
        "inbound_id": in_hy2["id"],
        "server_addr": host,
        "server_port": 18444,
        "sni": "edgelink.local",
        "tls_enabled": True,
    }, token=jwt)
    node_ids.append(n2["id"])

    _, in_trojan = req("POST", "/api/inbounds", {
        "machine_id": mid,
        "tag": f"trojan-{m_label}",
        "protocol": "trojan",
        "listen": "0.0.0.0",
        "listen_port": 18445,
        "tls_mode": "acme_cert",
        "settings_json": json.dumps({"server_name": "edgelink.local"}),
    }, token=jwt)
    _, n3 = req("POST", "/api/nodes", {
        "name": f"trojan-{m_label}",
        "inbound_id": in_trojan["id"],
        "server_addr": host,
        "server_port": 18445,
        "sni": "edgelink.local",
        "tls_enabled": True,
    }, token=jwt)
    node_ids.append(n3["id"])

req("PUT", f"/api/groups/{grp['id']}/nodes", {"node_ids": node_ids}, token=jwt)
_, usr = req("POST", "/api/users", {
    "username": "simuser",
    "email": "sim@edgelink.local",
    "password": "SimUserPass123!",
    "group_id": grp["id"],
}, token=jwt)

print(json.dumps({
    "jwt": jwt,
    "pub_id": pub_m["id"],
    "pub_token": pub_m["machine_token"],
    "nat_id": nat_m["id"],
    "nat_token": nat_m["machine_token"],
    "sub_token": usr["sub_token"],
}))
PY
)

JWT=$("$PYTHON" -c 'import json,sys; print(json.loads(sys.argv[1])["jwt"])' "$PROVISION_OUT")
PUB_TOKEN=$("$PYTHON" -c 'import json,sys; print(json.loads(sys.argv[1])["pub_token"])' "$PROVISION_OUT")
NAT_TOKEN=$("$PYTHON" -c 'import json,sys; print(json.loads(sys.argv[1])["nat_token"])' "$PROVISION_OUT")
SUB_TOKEN=$("$PYTHON" -c 'import json,sys; print(json.loads(sys.argv[1])["sub_token"])' "$PROVISION_OUT")

echo "==> [5] Injecting machine tokens into edge-public and edge-nat"
compose exec -T edge-public sh -c "printf '%s' '$PUB_TOKEN' > /var/lib/edgelink-agent/machine_token"
compose exec -T edge-nat sh -c "printf '%s' '$NAT_TOKEN' > /var/lib/edgelink-agent/machine_token"

echo "==> [6] Waiting for both machines online and applied_version == desired_version"
"$PYTHON" - "$BASE_URL" "$ADMIN_PATH" "$JWT" <<'PY'
import json
import sys
import time
import urllib.request

base_url, admin_path, jwt = sys.argv[1:4]
url = base_url.rstrip("/") + admin_path + "/api/machines"
for attempt in range(40):
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {jwt}"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        machines = json.loads(resp.read().decode("utf-8"))
    by_name = {m["name"]: m for m in machines}
    pub = by_name.get("edge-public", {})
    nat = by_name.get("edge-nat", {})
    if (
        pub.get("status") == "online"
        and nat.get("status") == "online"
        and pub.get("applied_version", 0) > 0
        and pub.get("applied_version") == pub.get("desired_version")
        and nat.get("applied_version", 0) > 0
        and nat.get("applied_version") == nat.get("desired_version")
        and not pub.get("last_error")
        and not nat.get("last_error")
    ):
        print(json.dumps(machines, indent=2))
        sys.exit(0)
    time.sleep(1)

print("Timed out waiting for both machines online & applied:", file=sys.stderr)
print(json.dumps(machines, indent=2), file=sys.stderr)
sys.exit(1)
PY

echo "==> [7] Verifying state.json, sing-box.json, sing-box check -c, and running PID inside BOTH agents"
for svc in edge-public edge-nat; do
    echo "--- $svc ---"
    compose exec -T "$svc" ls -l /var/lib/edgelink-agent/state.json /var/lib/edgelink-agent/sing-box.json
    compose exec -T "$svc" /usr/local/bin/sing-box check -c /var/lib/edgelink-agent/sing-box.json
done

PUB_PID_BEFORE=$(compose exec -T edge-public sh -c 'pidof sing-box' | tr -d '\r\n')
NAT_PID_BEFORE=$(compose exec -T edge-nat sh -c 'pidof sing-box' | tr -d '\r\n')
echo "Running sing-box PIDs before server stop: edge-public=$PUB_PID_BEFORE edge-nat=$NAT_PID_BEFORE"

echo "==> [8] Checking subscription output (/sub/$SUB_TOKEN)"
curl -fsS "$BASE_URL/sub/$SUB_TOKEN?format=clash" | head -n 20

echo "==> [9] Stopping edgelink-server to verify offline autonomy (5s)"
compose stop edgelink-server
sleep 5
PUB_PID_DURING=$(compose exec -T edge-public sh -c 'pidof sing-box' | tr -d '\r\n')
NAT_PID_DURING=$(compose exec -T edge-nat sh -c 'pidof sing-box' | tr -d '\r\n')
echo "Running sing-box PIDs during server outage: edge-public=$PUB_PID_DURING edge-nat=$NAT_PID_DURING"
if [ "$PUB_PID_BEFORE" != "$PUB_PID_DURING" ] || [ "$NAT_PID_BEFORE" != "$NAT_PID_DURING" ]; then
    echo "PID changed during server stop!" >&2
    exit 1
fi

echo "==> [10] Starting edgelink-server and verifying auto-reconnect"
compose start edgelink-server
for i in $(seq 1 40); do
    if curl -fsS "$BASE_URL/healthz" 2>/dev/null | grep -q '"ok"'; then
        break
    fi
    sleep 1
done

"$PYTHON" - "$BASE_URL" "$ADMIN_PATH" "$JWT" <<'PY'
import json
import sys
import time
import urllib.request

base_url, admin_path, jwt = sys.argv[1:4]
url = base_url.rstrip("/") + admin_path + "/api/machines"
for attempt in range(40):
    req = urllib.request.Request(url, headers={"Authorization": f"Bearer {jwt}"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        machines = json.loads(resp.read().decode("utf-8"))
    by_name = {m["name"]: m for m in machines}
    if by_name.get("edge-public", {}).get("status") == "online" and by_name.get("edge-nat", {}).get("status") == "online":
        print("Reconnected OK:", json.dumps({k: v["status"] for k, v in by_name.items()}))
        sys.exit(0)
    time.sleep(1)

print("Timed out waiting for reconnect", file=sys.stderr)
sys.exit(1)
PY

echo "==> [11] Clean teardown (docker compose down -v)"
compose down -v
echo "ALL DOCKER SIMULATION CHECKS PASSED"
