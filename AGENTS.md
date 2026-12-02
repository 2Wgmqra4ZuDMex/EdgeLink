# EdgeLink Workspace Rules

## Workflow, Terminology & Communication
- Follow [GLOSSARY.md](./GLOSSARY.md) domain terms consistently.
- When communicating in Chinese, refer to `edgelink-server` as **中心节点 / 中心服务器** and `edgelink-agent` as **边缘节点 / 边缘服务器** (avoid Master/Slave).
- For any multi-file feature or non-trivial change, always present a clear plan first and wait for explicit user approval (including execution mode preference, e.g. inline vs `/teamwork`) before editing code—never jump straight into coding immediately after clarifying questions.
- When presenting plans, task prompts, workflow/execution choices, or architecture trade-offs to the user in Chinese, translate everything into concrete everyday Chinese (**管理员怎么操作 / 用户看到什么 / 影响哪台服务器 / 安全护栏**)—never leave untranslated workflow or code jargon (such as `Native`, `Subagent-driven`, `Task 1-7`, SQL columns, or internal file names) in user-facing summaries or choices.

## Public Repository & Secret Hygiene
- This Git repository is public. Never commit `.env`, private SSH keys, `MASTER_SECRET`, DNS provider API tokens, local `.agents/` files, or local planning drafts under `docs/superpowers/`.
- Never print `MASTER_SECRET`, private keys, or provider tokens into chat responses, commit messages, logs, or documentation.

## Proxy Core (`sing-box`) Build Invariant
- Official prebuilt `sing-box` binaries omit the `with_v2ray_api` build tag, which breaks per-user traffic accounting in `edgelink-agent`.
- Always build `sing-box` from source (`git clone --depth 1 --branch <tag>`) with `with_v2ray_api` enabled in `deploy/prod/Dockerfile.agent` and `.github/workflows/release.yml`.
- Do not use `go install ...@<version>` with `GOBIN` set when cross-compiling (`GOOS`/`GOARCH` fails under `go install` with `GOBIN`).

## ACME DNS-01 (`lego/v4`) Invariant
- Never pass `dns01.DisableAuthoritativeNssPropagationRequirement()` (causes premature ACME checks and `NXDOMAIN`).
- Never pass `dns01.RecursiveNSsPropagationRequirement()` (`lego/v4` sends `RD=0` non-recursive queries to public resolvers like `1.1.1.1:53`, causing `SERVFAIL`).
- Custom DNS providers in `internal/server/cert/dns_providers.go` must implement `Timeout()` with an adequate propagation window (e.g., `180s` timeout / `3s` interval) and keep authoritative NS verification plus a brief propagation settle cushion.
- Surface upstream ACME/provider failures as structured `502` responses rather than opaque HTTP `500` errors.

## Wildcard TLS Certificate SNI Invariant
- Per RFC 6125, a wildcard certificate (`*.example.com`) covers single-level subdomains (`node.example.com`) and does **not** cover the bare apex domain (`example.com`).
- Never auto-fill or normalize wildcard cert SNI / WS Host to the bare apex domain; preserve concrete subdomains (see `resolveCertSNI` in `web/src/components/inbounds/inbound-form-dialog.tsx`).

## Edge Recursive DNS (Unbound) & Cross-Machine Resolution Invariant
- Managed Unbound configs must always hard-lock `interface: 127.0.0.1`, `port: 53`, `access-control: 0.0.0.0/0 refuse`, and `do-ip6: no` (unless IPv6 is explicitly opted in). Custom Unbound directives (`dns_settings_json.custom_conf`) must be validated via a strict fail-closed safe-tuning allowlist (never a denylist).
- On Debian/Ubuntu, on-demand `unbound` installation with `--no-install-recommends` must explicitly include `dns-root-data` so `/var/lib/unbound/root.key` is present for `unbound-checkconf`.
- Apply DNS **before** `sing-box` in Agent desired-state reconciliation; if `unbound-checkconf`, reload, or the `127.0.0.1:53` probe fails, roll back and abort without switching `sing-box` to `127.0.0.1:53`.
- Preserve cross-machine domain resolution: keep `{"action": "sniff"}` as route rule 0 and reject `"action": "resolve"` on rules targeting non-direct proxy/tunnel outbounds so final DNS lookup runs on the landing node.

## Edge Nginx & On-Demand Infra Invariant
- Debian 12 (`nginx 1.22.1`) and Ubuntu 24.04 (`nginx 1.24.0`) stock Nginx do **not** support standalone `http2 on;` (introduced in Nginx `1.25.1`). Adapt HTTP/2 directives to the node's reported `nginx_version` (`listen <port> ssl http2;` for `< 1.25.1`, `http2 on;` for `>= 1.25.1`) rather than assuming `>= 1.25.1`.
- Never emit `listen [::]:<port>;` unless explicitly opted in (`enable_ipv6: true`), because IPv4-only edge hosts (`disable_ipv6=1`) fail socket bind on IPv6.
- Never emit `default_server` on generated port-80 blocks so EdgeLink coexists safely with stock `/etc/nginx/sites-enabled/default`.
- Keep managed Nginx files isolated under `/etc/edgelink/nginx/{http,stream,snippets}`, never modify or delete host-owned sites, and include any touched host include bridge (`nginx.conf` / `conf.d/zz-edgelink-http.conf`) in the atomic byte-for-byte rollback snapshot.
- On-demand Edge infra auto-install (`nginx` + stream module, and Phase 2.3 `unbound`) must **only** run when enabled configs exist for that machine, using `DEBIAN_FRONTEND=noninteractive` with a bounded timeout; unconfigured/pure-proxy machines must skip without invoking package managers.

## NAT/Residential Ops Plane & Reverse Tunnel Invariant
- Ephemeral ops sessions (`web_pty` / `reverse_ssh_tcp`) must remain strictly gated by `machines.ops_ssh_enabled`, bounded TTL (`60–3600s`), `ops_audit_logs`, and a hardcoded `127.0.0.1:22`-only allowlist enforced on **both** Center and Agent.
- Data-plane reverse tunnels (`wireguard` / `wss_yamux` / `quic_mux`) must connect peer-to-peer between Entry and NAT Target (never routing proxy traffic through Center) and restrict Target dialing strictly to its allowlisted local loopback `sing-box` inbound port.
- Persist or re-sync long-lived edge runtime state (including `DesiredTunnels` alongside `SingboxConfig` / `PortHops`) across converged agent restarts so a local daemon restart never drops active tunnels.
- High-RTT tunnel throughput & anti-nesting: size `wss_yamux` / `quic_mux` stream/connection flow-control windows and WebSocket buffers for cross-border high-RTT BDP (never rely on `yamux.DefaultConfig()` 256 KiB stream windows or 4 KiB buffers); avoid nesting inner `hysteria2` inside `quic_mux` (oversized inner UDP packets fall back to a reliable stream and fight outer congestion control)—prefer plaintext inner `vless` (`tls_mode: none`) over encrypted outer tunnels.
- Entry port & loopback TLS safety: exclude the Entry machine's Hysteria2 `port_hopping` UDP ranges when allocating or validating `quic_mux`/`wireguard` tunnel ports; skip `:443` in inbound port suggestion when Nginx occupies `:443` (`nginx_stream_sni` or active `:443` site); auto-bind matching managed TLS certificates on standalone QUIC/WSS Entry endpoints; and protect `tls.insecure: true` on auto-created `127.0.0.1` loopback tunnel outbounds from being accidentally cleared during routine edits (such as changing bandwidth).
- Decoupled proxy UI & Hysteria2 bandwidth invariant: preserve the decoupled `/inbounds`, `/routes`, `/outbounds` workflow (keeping `/tunnels` as a backwards-compatible redirect) and reject deleting or stripping loopback binding from any inbound referenced by an active reverse tunnel; remember omitting Hysteria2 `up_mbps`/`down_mbps` disables Brutal (falls back to BBR) and server `up_mbps` maps to client download while server `down_mbps` maps to client upload.

## Multi-Hop Relay, External Deployer, Alerting & Edge Security Invariant
- `sing-box 1.14+` removes legacy top-level `geosite`/`geoip` route fields: always compile geo/AI route rules into `route.rule_set` entries (transparently migrating legacy inputs) and keep cross-machine `{"action": "sniff"}` domain preservation intact.
- Dedicated machine-to-machine `settings_json.relay_users` on landing inbounds must authenticate relay hops without being added to `experimental.v2ray_api.stats.users` (preventing double traffic billing).
- External `DeployProvider` SSH targets must require a pinned `host_key_fingerprint` unless `insecure_skip_host_key: true` is explicitly opted in, validate absolute cert/key paths strictly against shell metacharacters, and keep all provider/alert channel secrets AES-256-GCM encrypted and redacted from API views and error logs.
- Agent self-update (`upgrade_agent`) must remain fail-closed: enforce HTTPS (or configured Center origin) with canonical SSRF host/IP validation (blocking trailing-dot/private bypasses), mandatory 64-hex SHA-256 verification, `<tmp> -version` smoke check, `.bak` rollback, `control.ack` flush before restart, and `Restart=always` in `scripts/edgelink-agent.service`.
- Nginx `HTTPSecurityPolicy` must validate CIDRs via `netip`, preserve byte-exact output when unset, and bound access log analysis (`<= 4 MiB` tail read within allowlisted log directories).
- Never hardcode root-only paths (`/etc/edgelink/...`, `/var/log/...`) in Agent tests or CLI defaults without an overridable flag/config (`-cert-dir`, `-nginx-dir`, etc.) so non-root Linux CI runners pass cleanly.

## User Self-Service Portal (`/portal`), Plans & Monthly Reset Invariant
- Keep `/portal` disabled by default (`portal_settings.enabled = 0`) so `/` and disabled `/portal` return stealth `404`. When enabled, `/portal` HTML/JS/API must **never** expose `ADMIN_PATH`, `window.__EDGELINK_ADMIN_PATH__`, or plaintext `invite_code`, and must strictly isolate member sessions (`edgelink_portal_session`, domain-separated HMAC key, `aud: "edgelink_portal"`, `pwd_fp` password-change invalidation) from admin sessions (`401` across boundaries).
- Create the `system-pending-plan` group lazily via `EnsurePendingPlanGroup` (never pre-seeded in migrations so existing group-count tests stay valid), forbid deleting it or binding nodes to it, exclude pending-plan users from `ListActiveUsersForInbound` and `/sub/{token}` (`403`), and keep `/portal/api/nodes` strictly redacted (never exposing `public_ip`, `server_addr`, `server_port`, `machine_id`, or `telemetry_json`).
- Monthly traffic reset scheduling (`internal/server/lifecycle`) must embed `_ "time/tzdata"` with Windows-safe timezone fallback (`Asia/Shanghai`), preserve the user's anchor `reset_day` across short/leap months (`Jan 31 -> Feb 28/29 -> Mar 31`), jump cleanly past multi-month downtime in a single reset, and sync newly expired users exactly once per expiry cycle (`expiry_synced_at`, cleared on renewal).

## Frontend (`web/`) Stack & UX Invariant
- `web/` uses shadcn/ui v4 primitives backed by `@base-ui/react`: always use the `render={...}` prop (never Radix `asChild`).
- Default admin workflows to graphical templates with dropdown pickers (machines, certificates, existing inbounds) and live preview; place raw config / manual directive editors inside a collapsible Advanced Mode so routine operations require no hand-written syntax.

## API Compatibility & Verification Baseline
- Keep existing Phase 1 HTTP APIs (including `GET /api/traffic/logs`) and `internal/pkg/protocol` WebSocket frames backwards-compatible.
- Before claiming backend or frontend work complete, run and confirm:
  - Backend: `CGO_ENABLED=0 go vet ./...` and `CGO_ENABLED=0 go test -count=1 ./...`
  - Pre-release race & opaque E2E check: `CGO_ENABLED=0 go vet -tags=e2e_phase3 ./...`, `CGO_ENABLED=0 go vet -tags=e2e_portal ./...`, `CGO_ENABLED=1 go test -race -count=1 ./internal/agent/ops ./internal/agent/dnsmgr ./internal/agent/tunnel ./internal/agent/updater ./internal/server/lifecycle ./internal/server/api ./internal/server/store/sqlite ./internal/server/cluster ./internal/server/alert ./internal/server/cert ./internal/server/sub ./internal/server`, `CGO_ENABLED=0 go test -tags=e2e_phase3 -count=1 -run TestOpaqueE2E ./internal/server`, and `CGO_ENABLED=0 go test -tags=e2e_portal -count=1 -run TestOpaquePortalE2E ./internal/server`
  - Cross-platform test sockets: on Windows, never assume a single free ephemeral TCP port is bindable on UDP (Hyper-V/WinNAT excluded port ranges); retry/probe paired ports cleanly.
  - Frontend (`web/`): `npx tsc --noEmit`, `node --test src/lib/__tests__/*.test.ts`, and `npm run build`
