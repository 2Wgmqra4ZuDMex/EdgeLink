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

## API Compatibility & Verification Baseline
- Keep existing Phase 1 HTTP APIs (including `GET /api/traffic/logs`) and `internal/pkg/protocol` WebSocket frames backwards-compatible.
- Before claiming backend or frontend work complete, run and confirm:
  - Backend: `CGO_ENABLED=0 go vet ./...` and `CGO_ENABLED=0 go test -count=1 ./...`
  - Frontend (`web/`): `npx tsc --noEmit`, `node --test`, and `npm run build`
