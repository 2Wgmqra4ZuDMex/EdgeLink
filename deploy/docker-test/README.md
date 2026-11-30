# EdgeLink Local 3-Container Docker Simulation (`deploy/docker-test`)

This directory provides a self-contained 3-container Docker Compose cluster running real Linux `edgelink-server`, `edgelink-agent`, and `sing-box` (`v1.14.6` compiled with `with_v2ray_api`).

## Topology

- **`edgelink-server`**: Maps `127.0.0.1:8080:8080`, persists SQLite WAL DB in `edgelink_server_data`, pins `MASTER_SECRET`, and attaches to both `edge_public_net` and `edge_nat_internal`.
- **`edge-public`**: Simulates a public edge node on `edge_public_net` with host-published proxy ports (`127.0.0.1:18443/tcp`, `127.0.0.1:18444/udp`, `127.0.0.1:18445/tcp`).
- **`edge-nat`**: Simulates a NAT / private edge node attached **only** to `edge_nat_internal` (`internal: true`) with **zero** host-published ports (`ports:` omitted), connecting outbound to `ws://edgelink-server:8080/agent/ws`.

## Quick Start & Automated Verification

```bash
bash deploy/docker-test/verify.sh
```

Or manually:

```bash
docker compose -f deploy/docker-test/docker-compose.yml up -d --build
# Bootstrap /admin/api/auth/setup, login with TOTP 2FA, create edge-public & edge-nat,
# then write machine tokens to /var/lib/edgelink-agent/machine_token inside each container.
docker compose -f deploy/docker-test/docker-compose.yml down -v
```
