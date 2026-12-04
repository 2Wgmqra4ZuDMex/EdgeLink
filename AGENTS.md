# EdgeLink Workspace Rules

## Workflow, Terminology & Communication
- Use the domain terms in [GLOSSARY.md](GLOSSARY.md).
- When communicating in Chinese, refer to `edgelink-server` as **中心节点 / 中心服务器** and `edgelink-agent` as **边缘节点 / 边缘服务器** (avoid Master/Slave).
- Before editing code for a multi-file feature or non-trivial change, present the plan and wait for explicit user approval of both the plan and how to carry it out.
- Use everyday Chinese for plans and choices. Explain 管理员怎么操作、用户看到什么、影响哪台服务器、有哪些保护. Translate workflow and code jargon.

## Public Repository & Secret Hygiene
- This repo is public. Keep `.env`, secrets (including `MASTER_SECRET`, private SSH keys and provider tokens), `.agents/` and `docs/superpowers/` out of Git. Keep secret values out of chat, commit messages, logs and docs.

## Entry points & local development
- `cmd/edgelink-server` wires the API, SQLite and WebSocket. `internal/server/compiler` builds per-Machine Desired State and `internal/server/cluster` sends it. Migrations run on `sqlite.Open` (`internal/server/store/sqlite/db.go`).
- `cmd/edgelink-agent` dials `/agent/ws`. `internal/agent/client` reconciles Desired State and `internal/agent/coredriver` runs `sing-box` as a child process. Preserve compatibility of existing HTTP APIs (including `GET /api/traffic/logs`) and `internal/pkg/protocol` WebSocket frames.
- CI uses Node 22 and Go from `go.mod` (1.26.0). Run `npm ci && npm run build` in `web/` before Go builds/tests that import `edgelink/web`. `web/embed.go` embeds ignored `web/dist`, and Portal E2E requires its built `assets/`.
- Run `go run ./cmd/edgelink-server` from the root. Go reads process env and flags without loading `.env`. Reuse the same `MASTER_SECRET` for the same DB. In `web/`, `npm run dev` proxies APIs to `127.0.0.1:8080`. Set `VITE_ADMIN_PATH` and `VITE_PORTAL_PATH` to match the Center Node if its prefixes differ from `/admin` and `/portal`.

## Release & deployment
- Push a `vX.Y.Z` tag on the intended `main` commit. The workflow injects the tag via `-X main.version` and publishes Linux amd64/arm64 binaries and GHCR images. Tagging ordinary fix commits is supported. Keep published tags immutable and ship corrections as the next patch release. See [release.yml](.github/workflows/release.yml).
- Keep `sing-box` source-built with `with_v2ray_api` for per-user traffic accounting in `deploy/prod/Dockerfile.agent` and `.github/workflows/release.yml`. Check out the pinned upstream tag and use `go build` for cross-compilation. Official binaries omit the tag and `go install ...@<version>` with `GOBIN` set fails for a different target.
- For live deployment and upgrade procedures, load `edgelink-deploy-and-ops` (`.agents/skills/edgelink-deploy-and-ops/SKILL.md`, local and Git-ignored). The tracked deployment reference is [deploy/prod/README.md](deploy/prod/README.md).

## Certificates
- Keep authoritative DNS-01 checks and the settle delay in `internal/server/cert/acme.go`, plus provider propagation windows via `Timeout()`. In lego, `DisableAuthoritativeNssPropagationRequirement()` can cause premature `NXDOMAIN` and `RecursiveNSsPropagationRequirement()` can send `RD=0` to public resolvers and get `SERVFAIL`. Return structured `502` for upstream ACME/provider failures.
- For wildcard certificate SNI / WS Host, preserve a matching concrete subdomain (`resolveCertSNI` in `web/src/components/inbounds/inbound-form-dialog.tsx`). The bare apex is outside the wildcard.
- Require SSH deployers to pin `host_key_fingerprint` unless `insecure_skip_host_key` is explicitly set. Validate absolute cert/key paths against shell metacharacters. Keep provider and alert channel secrets AES-256-GCM encrypted and redacted in API views and logs.

## Edge DNS & Nginx
- Lock managed Unbound to `127.0.0.1:53` with `access-control: 0.0.0.0/0 refuse` and `do-ip6: no` unless opted in. Validate `dns_settings_json.custom_conf` with a fail-closed safe-tuning allowlist. Debian/Ubuntu installs with `--no-install-recommends` need both `unbound` and `dns-root-data` for `/var/lib/unbound/root.key`.
- Apply DNS **before** `sing-box`. If `unbound-checkconf`, reload or the loopback DNS probe fails, roll back DNS and abort before switching `sing-box` to it.
- Use `listen <port> ssl http2;` before Nginx 1.25.1 and `http2 on;` from 1.25.1 based on reported `nginx_version`. Emit IPv6 listeners only with `enable_ipv6: true` and omit `default_server` from generated port-80 blocks.
- Keep managed Nginx files under `/etc/edgelink/nginx/{http,stream,snippets}`. Preserve host-owned sites and include touched host include bridges (`nginx.conf` or `conf.d/zz-edgelink-http.conf`) in the byte-exact rollback. Validate policy CIDRs via `netip`, preserve output when the policy is unset and limit log tails to 4 MiB per file under allowlisted directories.
- Auto-install Nginx (and stream module if needed) or Unbound only when the Machine has relevant enabled config. Keep apt noninteractive with bounded timeouts. Use overridable paths in CLI defaults and temp paths in tests so non-root CI can run.

## Reverse tunnels & routing
- Reverse Tunnel traffic goes directly between Entry and NAT Target, bypassing the Center Node. Limit Target dialing to its configured `127.0.0.1` `sing-box` inbound port. Keep `Tunnels` in Agent Applied State alongside `SingboxConfig` and `PortHops` for cold restore. Block deleting or removing loopback reachability from an inbound used by an active tunnel.
- Preserve high-RTT flow-control windows and WebSocket buffers in `wss_yamux` and `quic_mux`. `quic_mux` tries unordered fragmentation for oversized UDP (including inner Hysteria2) when the peer supports it. Retain reliable-stream fallback for legacy peers or when fragmentation cannot fit (`quic_frag.go`, `quic_manager.go`).
- In `quic_mux`, explicit Reno ignores bandwidth. Otherwise each positive `up_mbps` (Target sender) or `down_mbps` (Entry sender) selects Brutal in that direction, with BBR in a direction set to zero. To switch both directions from Brutal to BBR, set `congestion_control: bbr` and explicitly set **both** bandwidth fields to `0`.
- The Center Node validates Salamander against both current authenticated Edge Node connections. Both must report a stable release `>= v0.6.3` (`routing.go`, `hub.go`, `internal/pkg/protocol/tunnel_compat.go`).
- Exclude Entry Hysteria2 port-hop UDP ranges when allocating or validating QUIC/WireGuard ports. Skip `:443` in inbound suggestions when Nginx owns it. Auto-bind matching managed certificates for standalone QUIC/WSS endpoints and preserve `tls.insecure: true` on auto-created loopback outbounds during routine edits.
- Keep `/inbounds`, `/routes`, `/outbounds` separate and `/tunnels` as a redirect. On Hysteria2 inbounds, leaving both bandwidth fields unset uses BBR. Server `up_mbps` maps to client download and `down_mbps` to client upload.
- Keep `{"action":"sniff"}` at route rule 0 and reject `resolve` with non-direct outbounds so domains reach the landing node. Compile legacy `geoip`/`geosite` into `route.rule_set` for `sing-box` 1.14+. Keep hop credentials in `relay_users` out of `experimental.v2ray_api.stats.users` to avoid double billing.

## Remote operations & self-update
- Gate `web_pty` / `reverse_ssh_tcp` with `machines.ops_ssh_enabled` on the Center Node and `ALLOW_OPS_SSH` on the Edge Node. Enforce the 60–3600s TTL and literal `127.0.0.1:22` reverse SSH target on both, with `ops_audit_logs` on the Center Node.
- `upgrade_agent` requires HTTPS except for the configured Center origin, canonical host/IP and redirect validation, a 64-hex SHA-256, `<tmp> -version` and `.bak` rollback. Enqueue `control.ack` successfully and delay restart to give it time to flush. Keep `Restart=always` in `scripts/edgelink-agent.service`.

## Portal & monthly resets
- Keep `/` and the default-disabled `/portal` stealth `404`. Keep the admin path and plaintext invite code out of Portal HTML/JS/API. Isolate Portal sessions (`401` across boundaries) with cookie `edgelink_portal_session`, domain-separated HMAC, `aud: "edgelink_portal"` and `pwd_fp` invalidation on password changes.
- Create `system-pending-plan` lazily via `EnsurePendingPlanGroup`. Forbid deletion or node bindings, exclude its members from active inbounds and `/sub/{token}` (`403`), and keep `/portal/api/nodes` free of machine IDs, public IPs, addresses, ports and raw telemetry.
- Keep embedded `time/tzdata` and `Asia/Shanghai` fallback. Preserve `reset_day` across short/leap months (Jan 31 → Feb 28/29 → Mar 31), catch up downtime with one reset and sync expiry once per cycle (`expiry_synced_at` clears on renewal).

## Frontend conventions
- `web/` uses shadcn/ui v4 primitives backed by `@base-ui/react`: always use the `render={...}` prop (never Radix `asChild`).
- Default to graphical templates with pickers and live preview. Put raw config and manual directives in collapsible Advanced Mode.

## Verification
- Match [CI](.github/workflows/ci.yml) before calling backend or frontend changes complete. In `web/`, run `npm ci`, `npx tsc --noEmit`, `node --test src/lib/__tests__/*.test.ts`, then `npm run build`. For a type-only check of app source, use `npx tsc --noEmit -p tsconfig.app.json` (root `tsconfig.json` only references it).
- From the root after building `web/dist`, run `CGO_ENABLED=0 go vet ./...` and `CGO_ENABLED=0 go test -count=1 ./...`. CI race coverage is `CGO_ENABLED=1 go test -race -count=1 ./...` on Ubuntu.
- To run one package, replace `./...` with its path. For one test, use `CGO_ENABLED=0 go test -count=1 -run '^TestUDPFragReassembler_BoundsExpiryAndMalformed$' -v ./internal/agent/tunnel`.
- CI's opaque E2E job runs `CGO_ENABLED=0 go vet -tags=e2e_phase3 ./...` and `CGO_ENABLED=0 go test -tags=e2e_phase3 -count=1 -timeout=15m -run TestOpaqueE2E ./internal/server`. Keep the Ubuntu run for Linux-only checks.
- Also run the pre-release Portal checks (outside CI): `CGO_ENABLED=0 go vet -tags=e2e_portal ./...` and `CGO_ENABLED=0 go test -tags=e2e_portal -count=1 -run TestOpaquePortalE2E ./internal/server`. For one nested case, replace the `-run` value with `'^TestOpaquePortalE2E$/^Tier1$/^T1_5_PortalStaticAssetsVsRoot404$'` and use `-v` to confirm the leaf ran.
- The separate `go test -tags=e2e ./tests/e2e` suite can silently skip binary-dependent tests. Build both entry points under `bin/` (with `.exe` on Windows) or set `EDGELINK_SERVER_BIN` and `EDGELINK_AGENT_BIN` to absolute paths. Leave `EDGELINK_SERVER_URL` unset for an isolated local run.
- Real Linux local smoke test: `bash deploy/docker-test/verify.sh` requires Docker Compose and Python and resets the test stack's volumes.
- On Windows, probe both TCP and UDP when reserving a paired test port and retry if either fails. Hyper-V/WinNAT can exclude one protocol only.
