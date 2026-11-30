# EdgeLink Workspace Rules

## Terminology & Communication
- Follow [GLOSSARY.md](./GLOSSARY.md) domain terms consistently.
- When communicating in Chinese, refer to `edgelink-server` as **中心节点 / 中心服务器** and `edgelink-agent` as **边缘节点 / 边缘服务器** (avoid Master/Slave).

## Public Repository & Secret Hygiene
- This Git repository is public. Never commit `.env`, private SSH keys, `MASTER_SECRET`, DNS provider API tokens, or local `.agents/` files.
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

## Edge DNS Mode Safety Guardrail
- Do not switch an Edge Node's `dns_mode` to `unbound_local` or `knot_local` unless a local resolver is verified listening on `127.0.0.1:53` (until Phase 2.3 `DNSManager` auto-management is implemented).

## Edge Nginx & On-Demand Infra Invariant
- Debian 12 (`nginx 1.22.1`) and Ubuntu 24.04 (`nginx 1.24.0`) stock Nginx do **not** support standalone `http2 on;` (introduced in Nginx `1.25.1`). Adapt HTTP/2 directives to the node's reported `nginx_version` (`listen <port> ssl http2;` for `< 1.25.1`, `http2 on;` for `>= 1.25.1`) rather than assuming `>= 1.25.1`.
- Never emit `listen [::]:<port>;` unless explicitly opted in (`enable_ipv6: true`), because IPv4-only edge hosts (`disable_ipv6=1`) fail socket bind on IPv6.
- Never emit `default_server` on generated port-80 blocks so EdgeLink coexists safely with stock `/etc/nginx/sites-enabled/default`.
- Keep managed Nginx files isolated under `/etc/edgelink/nginx/{http,stream,snippets}`, never modify or delete host-owned sites, and include any touched host include bridge (`nginx.conf` / `conf.d/zz-edgelink-http.conf`) in the atomic byte-for-byte rollback snapshot.
- On-demand Edge infra auto-install (`nginx` + stream module, and Phase 2.3 `unbound`) must **only** run when enabled configs exist for that machine, using `DEBIAN_FRONTEND=noninteractive` with a bounded timeout; unconfigured/pure-proxy machines must skip without invoking package managers.

## Frontend (`web/`) Stack & UX Invariant
- `web/` uses shadcn/ui v4 primitives backed by `@base-ui/react`: always use the `render={...}` prop (never Radix `asChild`).
- Default admin workflows to graphical templates with dropdown pickers (machines, certificates, existing inbounds) and live preview; place raw config / manual directive editors inside a collapsible Advanced Mode so routine operations require no hand-written syntax.

## API Compatibility & Verification Baseline
- Keep existing Phase 1 HTTP APIs (including `GET /api/traffic/logs`) and `internal/pkg/protocol` WebSocket frames backwards-compatible.
- Before claiming backend or frontend work complete, run and confirm:
  - Backend: `CGO_ENABLED=0 go vet ./...` and `CGO_ENABLED=0 go test -count=1 ./...`
  - Frontend (`web/`): `npx tsc --noEmit`, `node --test src/lib/__tests__/*.test.ts`, and `npm run build`
