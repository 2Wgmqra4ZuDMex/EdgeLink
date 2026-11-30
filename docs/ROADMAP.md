# EdgeLink 分阶段实施路线图（ROADMAP）

> 本文档规划了 **EdgeLink** 从核心控制面、边缘运维闭环、高阶编排到商业化扩展的完整演进路径。每个阶段均有明确的交付物与可验证的验收标准。

---

## Phase 0：架构定稿与参考基线（已完成）

- [x] 建立隔离的根目录 `.gitignore`（排除 `references/`、`.codegraph/`、数据库与构建产物）
- [x] 拉取四大参考仓库至 `references/`（`s-ui`、`Xboard`、`nginx-ui`、`certimate`）
- [x] 完成 `/grill-me` 10 项核心决策并更新架构文档（`docs/ARCHITECTURE.md`、`docs/DATA_MODEL.md`、`docs/ROADMAP.md`）

---

## Phase 1：MVP — 多机代理核心与纯节点订阅闭环

**目标**：跑通「`edgelink-server` 单端口中心节点 + `edgelink-agent` 裸机 systemd 守护进程 + `sing-box` 核心三件套 + 用户分组与纯节点多端订阅」的最小可用多节点代理系统。

### 核心交付物
1. **Go Monorepo 工程骨架（Sprint 1）**：
   - 初始化 `go.mod`（无 CGO 纯 Go `modernc.org/sqlite` WAL 模式）、`cmd/edgelink-server`、`cmd/edgelink-agent`、核心领域包与数据库迁移。
   - 完成中心节点 ↔ 边缘节点出站 WebSocket 通信框架（Token 认证、心跳、断线退避重连、本地 `state.json` 自治快照）。
   - 单端口统一 HTTP/WSS 入口，管理接口严格挂载于自定义 `ADMIN_PATH` 并受密码 + TOTP 2FA 保护。
2. **`CoreDriver` 与 `sing-box` 编排（Sprint 1）**：
   - 实现 `ProcessDriver` 托管本机 `sing-box` 子进程，支持异常拉起与流量统计采集（增量游标不丢账）。
   - 中心端实现 `sing-box` 配置编译器，首批支持核心三件套：**`VLESS-Reality`**、**`Hysteria2`**、**`Trojan`**。
3. **物理与逻辑分离的节点模型（Sprint 1）**：
   - 支持登记 Machine（含 `region`、`network_mode` 公网/NAT 标识、`edge_443_mode`）、配置物理 `Inbound`、映射逻辑 `Node`（地址/端口/SNI/倍率/排序）。
4. **用户、分组与纯节点多格式订阅（Sprint 1）**：
   - 管理员登录认证（`ADMIN_PATH` + TOTP 2FA）、用户 CRUD、用户分组与流量/到期限制（含超额/过期自动从节点剔除）。
   - 实现 `Subscription Engine`：**仅输出纯节点列表**（Clash/Mihomo `proxies:` YAML、`sing-box` `outbounds` JSON、Base64 URI + `Subscription-Userinfo` 响应头），分流规则完全交由客户端管理。
5. **Web 管理台与裸机部署脚本（Sprint 2）**：
   - 使用 React + TypeScript + Vite + Tailwind CSS + shadcn/ui 构建现代管理台并通过 `go:embed` 打入 `edgelink-server` 单二进制；提供边缘节点一键安装脚本与 systemd 服务模板。

### Phase 1 验收标准
- 两台以上测试机运行 `agent` 后自动在 Master 上线；
- 在 Master 修改用户组授权或新增协议入站后，Agent 在数秒内完成 `sing-box` 更新并使新配置生效；
- 在 Clash Verge / sing-box / Shadowrocket 客户端拉取同一订阅链接均能正确解析纯节点列表并连通；
- 产生代理流量后能在面板看到各用户与各节点增量消耗；断掉中心节点期间代理连接保持正常。

---

## Phase 2：边缘基建闭环 — 证书 + Nginx + 本机 DNS + 住宅/NAT 反向接入

**目标**：打通 Certimate 与 Nginx UI 的核心能力，补齐多国边缘节点本机纯递归 DNS，以及无公网 IP 住宅/NAT VPS 的点对点反向代理隧道与按需反向 SSH 运维。

### 核心交付物
1. **统一证书引擎（Cert Engine）**：
   - 加密存储 DNS 凭据（`access_credentials`，首批接入 **Cloudflare**、**阿里云 DNS**、**腾讯云 DNSPod**）。
   - 集成 `go-acme/lego` 支持 `DNS-01`（含泛域名全球分发）与 `HTTP-01` 签发，内置定时自动续期任务。
   - 实现 `ClusterAgentDeployer`：证书签发或续期后自动推送给所有绑定该证书的 `machines`，并联动重载关联 Nginx 与 `sing-box`。
2. **Agent Nginx 原子管理**：
   - Master 端实现 HTTP 站点（伪装站、WS/gRPC/XHTTP 反代）与 Stream（443 端口按 SNI 分流给伪装站与多个 `sing-box` 入站）的模板编译器。
   - Agent 端实现 `ApplyLock → Snapshot → Render → nginx -t → reload → 失败自动恢复快照并报错回传` 全链路。
3. **本机纯递归 DNS 托管（`DNSManager`）**：
   - 默认托管 **Unbound**（强制仅监听 `127.0.0.1:53`、限定内存缓存上限、开启 `qname-minimisation`/`prefetch`、IPv4/IPv6 出口对齐），采用 `unbound-checkconf` 校验与失败自动回滚；接口层预留 Knot Resolver。
   - 编译跨机转发配置时自动强制由最终落地机完成域名解析（`sniff` 透传域名，不在入口机提前解析）。
4. **无公网 IP 住宅/NAT 节点反向接入**：
   - **运维面**：中心节点下发 `ops.session_open`（带 TTL 自动销毁）复用控制面 WebSocket 提供 Web PTY 终端与临时本地反向 SSH（限定 `127.0.0.1:22`）。
   - **数据面**：优先通过 `sing-box` 原生 **WireGuard** 反向互连至公网入口机，并在封 UDP 网络下提供 `wss_yamux` 加密反向隧道兜底（流量直连入口机，不经过中心节点）。
5. **「一键上线新 VPS」向导**：
   - 支持选择「公网边缘机（`nginx_stream_sni` / `singbox_direct`）」或「无公网住宅/NAT 落地机」模板，自动完成：DNS 解析 → 泛域名证书分发 → Nginx 伪装/SNI → 本机 Unbound → `sing-box` / 反向隧道 → 逻辑节点与分组绑定。

### Phase 2 验收标准
- 证书到期或手动续期后，无需人工登录任何 VPS，集群内多国 Nginx 与 Hysteria2/Trojan 节点自动切换至新证书；
- 故意注入错误 Nginx 或 Unbound 配置下发时，Agent 自动拦截并回滚至上一可用快照，面板准确展示失败原因而不中断线上服务；
- 将一台无公网入站端口的模拟 NAT/住宅机器运行 `agent` 连入后：管理员可在控制台通过按需反向 SSH/Web 终端登录该机，且更换该机出口 IP / 断开重连后，经公网入口机 + 点对点反向隧道的代理节点在数秒内自动恢复可用。

---

## Phase 3：高阶编排、外部生态与运维增强

**目标**：覆盖复杂跨国中转组网场景，补齐外部云厂商证书分发及运维监控能力。

### 核心交付物
1. **中转与多跳链式编排**：
   - 可视化配置 `Outbound`（`detour` 链式出站、WARP、住宅 Socks5/反向隧道落地）与 `RouteRule`（按入站/域名/Geo 分流，如仅将 AI/高风控域名导流至住宅落地）。
   - 逻辑节点自动关联“中转入口机 + 远端落地机”，自动生成双端配置并强制落地机本机 DNS 解析。
2. **外部 `DeployProvider` 插件扩展**：
   - 开放外部证书部署器：Cloudflare SSL、阿里云 CDN/SLB/ESA、腾讯云 CDN/CLB、通用 SSH 与 Webhook。
3. **日志、审计与告警**：
   - 节点掉线、流量异常、证书签发/续期失败的 Telegram / Webhook / Email 通知；
   - Agent 一键自更新、Nginx 访问日志基础分析与安全拦截策略。

### Phase 3 验收标准
- 可在面板直接编排「国内/CN2 中转入口 → 海外落地机」链路且无需手写 JSON；
- 同一张证书可同时部署到集群 VPS 与外部 CDN/Webhook 目标。

---

## Phase 4：商业化扩展包（按需启用，模块隔离）

**目标**：在不污染核心代理与基建模型的前提下，按需启用完整的对外运营能力。

### 核心交付物
1. **用户自助门户（User Portal）**：
   - 独立前端视图/路由：用户注册/登录、套餐选购、订阅管理、节点状态查看、流量重置与工单提交。
2. **套餐、订单与支付网关插件**：
   - 实现 `plans`、`orders`、`payment_gateways` 与可插拔支付接口（Stripe / 易支付 / 支付宝 / USDT 等）。
   - 支付回调统一通过 `EntitlementService` 写入 `entitlement_grants` 流水，幂等更新 `users` 的分组、流量与到期时间。
3. **运营配套模块**：
   - 优惠券、礼品卡、邀请返佣与公告系统，通过 `HookBus` 响应用户注册、成单与到期事件。

### Phase 4 验收标准
- 可通过配置开关整体启用/禁用商业化门户；关闭状态下不影响 Phase 1~3 的自用/内部管控全部功能；
- 模拟支付回调重复投递时，`EntitlementService` 保证权益只发放一次（幂等性验证通过）。
