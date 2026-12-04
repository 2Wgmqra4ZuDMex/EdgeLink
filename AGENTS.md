# EdgeLink Workspace Rules

## Workflow
- Before coding a multi-file feature or non-trivial change, present the plan and wait for explicit user approval of both the plan and how to carry it out. Use everyday Chinese to explain how the admin operates it, what users see, which server it affects, and what protects them.
- Don't over-design. This is a single-admin deployment with a few Machines. Build the smallest change that meets the agreed outcome. Don't add modes, switches, settings, abstractions, or protection layers the user didn't ask for. List them in the plan as optional follow-ups and let the user choose. Fix only rare races the change itself introduces or worsens, and note existing ones as known issues.
- In Chinese, call `edgelink-server` **中心节点 / 中心服务器** and `edgelink-agent` **边缘节点 / 边缘服务器**. Follow [GLOSSARY.md](GLOSSARY.md).
- This repo is public. Keep `.env`, secrets (including `MASTER_SECRET`, private SSH keys, and provider tokens), `.agents/`, and `docs/superpowers/` out of Git. Keep secret values out of chat, commit messages, logs, and docs.

## Entry points & local development
- `cmd/edgelink-server` wires the API, SQLite, and `internal/server/cluster`. The cluster uses `internal/server/compiler` to build per-Machine Desired State and delivers it over `/agent/ws`. `sqlite.Open` runs migrations in `internal/server/store/sqlite`.
- `cmd/edgelink-agent` wires `internal/agent/client` for Desired State and offline restore, and `internal/agent/coredriver` for the `sing-box` subprocess. Preserve existing HTTP API contracts, including `GET /api/traffic/logs` under the admin prefix.
- Use Node 22 and the Go version in `go.mod`. Build with `npm ci && npm run build` in `web/` before Go commands that compile `edgelink/web`. `web/embed.go` embeds ignored `web/dist`, and Portal E2E requires its built `assets/`.
- Run `go run ./cmd/edgelink-server` from the root. It reads process env and flags without loading `.env`. Set a persistent `MASTER_SECRET` for the same DB so sessions and encrypted keys survive restarts.
- `npm run dev` in `web/` proxies admin and Portal APIs to `127.0.0.1:8080`. Export `VITE_ADMIN_PATH` and `VITE_PORTAL_PATH` before starting Vite when using custom prefixes.
- `references/` contains Git-ignored upstream checkouts for read-only reference. Exclude them when searching or editing EdgeLink code.

## Desired State delivery (shared by every Machine)
- Config changes, reconnects, and lagging heartbeats share the send path in `internal/server/cluster/hub.go`. Heartbeat resend backoff starts at 30s, doubles, and caps at 5m. Same-version frames can reapply port hops or restart `sing-box` on older Edge Nodes and interrupt traffic. Compare changes to send timing, frame contents, version bumps, or cooldown against the last released tag and call them out in the plan.
- If adding a DB snapshot to `compileDesiredState`, cover the whole frame and its version. `cert.Service.BuildMachineCerts` separately rereads inbounds, Nginx configs, deployments, and tunnels. A partial snapshot can mix versions.
- The Center Node must work with the previous released Edge Node. Keep new `internal/pkg/protocol` payload fields optional, gate new wire behavior on peer support, and report unsupported features as unavailable.

## Release & deployment
- Push a `vX.Y.Z` tag on the intended `main` commit. Keep published tags immutable and ship corrections as the next patch. The workflow injects `-X main.version` and publishes Linux amd64/arm64 binaries and GHCR images. See [release.yml](.github/workflows/release.yml).
- For per-user traffic accounting, cross-build the pinned upstream `sing-box` source with `go build` and `with_v2ray_api`. Keep the release workflow and `deploy/prod/Dockerfile.agent` aligned. Official binaries lack the tag, and `go install ...@<version>` with `GOBIN` set fails for a different target.
- For live deployment and upgrades, load the local `edgelink-deploy-and-ops` skill. The tracked reference is [deploy/prod/README.md](deploy/prod/README.md).

## Certificates
- Preserve authoritative DNS-01 checks and the settle delay in `internal/server/cert/acme.go`, plus provider propagation windows from `Timeout()`. In lego, `DisableAuthoritativeNssPropagationRequirement()` can cause premature `NXDOMAIN` and `RecursiveNSsPropagationRequirement()` can send `RD=0` to public resolvers and get `SERVFAIL`. Return structured `502` for upstream ACME/provider failures.
- For wildcard certificate SNI / WS Host, preserve a matching concrete subdomain (`resolveCertSNI` in `web/src/components/inbounds/inbound-form-dialog.tsx`). The bare apex is outside the wildcard.
- Require SSH deployers to pin `host_key_fingerprint` unless `insecure_skip_host_key` is explicitly set. Validate absolute cert/key paths against shell metacharacters. Keep provider and alert channel secrets AES-256-GCM encrypted and redacted in API views and logs.

## Edge DNS & Nginx
- Bind managed Unbound to `127.0.0.1:53` with `access-control: 0.0.0.0/0 refuse` and default `do-ip6: no`. Validate `dns_settings_json.custom_conf` with a fail-closed allowlist. Debian/Ubuntu installs with `--no-install-recommends` need `unbound` and `dns-root-data` for `/var/lib/unbound/root.key`.
- Apply DNS before `sing-box`. Roll back DNS and abort the switch if `unbound-checkconf`, reload, or the loopback DNS probe fails.
- Use `listen <port> ssl http2;` below Nginx 1.25.1 and `http2 on;` from 1.25.1 based on reported `nginx_version`. Emit IPv6 listeners only with `enable_ipv6: true` and omit `default_server` on port 80.
- Keep managed files in `/etc/edgelink/nginx/{http,stream,snippets}`. Preserve host-owned sites and restore any touched `nginx.conf` or `conf.d/zz-edgelink-http.conf` byte-for-byte on rollback. Validate policy CIDRs with `netip`, preserve output with no policy, and cap log tails at 4 MiB per file under allowlisted directories.
- Auto-install Nginx, its stream module, and Unbound only for relevant enabled Machine config. Keep apt noninteractive and time-bounded, CLI paths overridable, and tests runnable with temp paths and no root.

## Reverse tunnels & routing
- Reverse Tunnel traffic runs directly between Entry and NAT Target. Limit Target dialing to the configured `127.0.0.1` `sing-box` inbound port and block deletion or loss of loopback reachability while an active tunnel uses it. Persist `Tunnels` with `SingboxConfig` and `PortHops` for offline restore.
- Preserve high-RTT flow-control windows and WebSocket buffers in `wss_yamux` and `quic_mux`. QUIC tries negotiated unordered fragmentation for oversized UDP, including inner Hysteria2. Keep reliable-stream fallback for older peers or when fragments cannot fit.
- For `quic_mux`, explicit Reno ignores bandwidth. Otherwise each positive `up_mbps` (Target sender) or `down_mbps` (Entry sender) selects Brutal for that direction, and zero selects BBR. To switch both to BBR, set `congestion_control: bbr` and explicitly zero both bandwidth fields.
- Gate Salamander on both current authenticated Edge Node connections reporting stable `>= v0.6.3` (`internal/pkg/protocol/tunnel_compat.go`).
- Exclude Entry Hysteria2 port-hop UDP ranges from QUIC/WireGuard port allocation and validation. Skip `:443` in inbound suggestions when Nginx owns it. Auto-bind matching managed certs to standalone QUIC/WSS and preserve `tls.insecure: true` on auto-created loopback outbounds during edits.
- Hysteria2 inbounds use BBR with both bandwidth fields unset. Server `up_mbps` means client download and `down_mbps` means client upload.
- Keep `{"action":"sniff"}` at route rule 0 and reject `resolve` with non-direct outbounds so domains reach the landing node. Compile legacy `geoip`/`geosite` into `route.rule_set` for `sing-box` 1.14+. Exclude `relay_users` from `experimental.v2ray_api.stats.users` to avoid double billing.

## Remote operations & self-update
- Gate `web_pty` / `reverse_ssh_tcp` with `machines.ops_ssh_enabled` on the Center Node and `ALLOW_OPS_SSH` on the Edge Node. Enforce the 60–3600s TTL and literal `127.0.0.1:22` reverse SSH target on both, with `ops_audit_logs` on the Center Node.
- `upgrade_agent` requires HTTPS except for the configured Center origin, canonical host/IP and redirect validation, a 64-hex SHA-256, `<tmp> -version` and `.bak` rollback. Enqueue `control.ack` successfully and delay restart to give it time to flush. Keep `Restart=always` in `scripts/edgelink-agent.service`.

## Portal & monthly resets
- Keep `/` and default-disabled `/portal` on stealth `404`. Keep the admin path and plaintext invite code out of Portal HTML/JS/API responses. Isolate Portal sessions (`401` across boundaries) with `edgelink_portal_session`, domain-separated HMAC, `aud: "edgelink_portal"`, and password-change invalidation via `pwd_fp`.
- Create `system-pending-plan` lazily with `EnsurePendingPlanGroup`. Forbid deletion or node bindings, exclude members from active inbounds, and return `403` for their `/sub/{token}`. Keep machine IDs, public IPs, addresses, ports, and raw telemetry out of `/portal/api/nodes`.
- Embed `time/tzdata` and preserve the `Asia/Shanghai` fallback. Keep the original `reset_day` across short/leap months, catch up downtime with one reset, and clear `expiry_synced_at` on renewal so expiry syncs once per cycle.

## Frontend conventions
- Use Base UI's `render={...}` with shadcn/ui v4 primitives. Default to graphical templates, pickers, and live preview, with raw config and manual directives in collapsible Advanced Mode.
- Keep `/inbounds`, `/routes`, and `/outbounds` separate and `/tunnels` as a redirect.

## Verification
- Match [CI](.github/workflows/ci.yml). In `web/`, run `npm ci`, `npx tsc --noEmit`, `node --test src/lib/__tests__/*.test.ts`, then `npm run build`. For a type-only check of app source, use `npx tsc --noEmit -p tsconfig.app.json`. The root config only references the app project.
- After the web build, run `CGO_ENABLED=0 go vet ./...` and `CGO_ENABLED=0 go test -count=1 ./...` from the root. CI runs `CGO_ENABLED=1 go test -race -count=1 ./...` on Ubuntu. For a single package use its path in place of `./...`. For one test, run `CGO_ENABLED=0 go test -count=1 -v -run '^TestUDPFragReassembler_BoundsExpiryAndMalformed$' ./internal/agent/tunnel`.
- The opaque Phase 3 and Portal E2E suites build their own binaries. CI runs `CGO_ENABLED=0 go vet -tags=e2e_phase3 ./...` and `CGO_ENABLED=0 go test -tags=e2e_phase3 -count=1 -timeout=15m -run TestOpaqueE2E ./internal/server`. Use Ubuntu for Linux-only cases.
- Separately at pre-release, run `CGO_ENABLED=0 go vet -tags=e2e_portal ./...` and `CGO_ENABLED=0 go test -tags=e2e_portal -count=1 -run TestOpaquePortalE2E ./internal/server`. For a nested case use `-v -run '^TestOpaquePortalE2E$/^Tier1$/^T1_5_PortalStaticAssetsVsRoot404$'` and confirm the leaf ran.
- `go test -tags=e2e -v ./tests/e2e` skips binary-dependent cases when binaries are missing. Build `bin/edgelink-server` and `bin/edgelink-agent` (`.exe` on Windows) or set `EDGELINK_SERVER_BIN` and `EDGELINK_AGENT_BIN` to absolute paths. Unset `EDGELINK_SERVER_URL` for an isolated run.
- `bash deploy/docker-test/verify.sh` exercises real Linux services with Docker Compose and Python and resets the test stack's volumes.
- On Windows, probe both TCP and UDP for a paired test port and retry if either fails. Hyper-V/WinNAT may exclude only one protocol.
