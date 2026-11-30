# EdgeLink 系统总体架构设计（ARCHITECTURE）

> 本文档定义 **EdgeLink（自建全链路代理与边缘基建平台）** 的总体架构、边界划分、参考项目取舍与关键架构决策（ADR）。  
> 核心定位：**中心节点（`edgelink-server`） + N 个边缘节点守护进程（`edgelink-agent`）**，全 Go 技术栈实现，整合域名证书、边缘 Nginx 反代/SNI、多节点 `sing-box` 编排与纯节点多端订阅分发，同时为未来商业化能力预留清晰隔离的扩展边界。

---

## 0. 已冻结架构决策汇总（Grill-Me 终版）

| 序号 | 决策项 | 冻结结论 |
| :--- | :--- | :--- |
| 1 | **项目命名与二进制** | **EdgeLink**（模块名 `edgelink`，中心节点 `edgelink-server` / 边缘节点 `edgelink-agent`） |
| 2 | **中心节点部署** | 部署于海外公网 VPS，**单端口统一对外**（HTTP/HTTPS/WSS），管理后台通过**自定义 `ADMIN_PATH` + TOTP 2FA** 保护；支持 Docker 与单二进制 |
| 3 | **边缘节点部署** | **裸机一键安装脚本 + systemd 服务**（极省内存，原生控制宿主机 Nginx / Unbound / `sing-box` / SSH） |
| 4 | **公网边缘 443 共存** | 支持双模式 `edge_443_mode`：`nginx_stream_sni`（默认，443 TCP 按 SNI 分流给网站/反代 + Reality/Trojan + 反向隧道，UDP 443 给 Hy2）与 `singbox_direct`（纯代理机免装 Nginx） |
| 5 | **无公网 IP 反向 SSH** | 同时支持网页 **Web PTY 终端** 与按需限时（TTL 自动过期）**本地反向 SSH 入口**（目标限定 `127.0.0.1:22`） |
| 6 | **无公网 IP 数据面通道** | 通过公网边缘节点中转 + `sing-box` 路由规则实现；底层优先 `sing-box` 原生 **WireGuard** 反向互连，保留 Agent 内置 **TLS/WSS** 反向隧道作为封 UDP 时的兜底 |
| 7 | **`sing-box` 托管方式** | Phase 1 采用 `ProcessDriver`（受控独立子进程 + 防抖重载），故障隔离且可独立热升级内核；`CoreDriver` 接口预留未来内嵌零断连热更新 |
| 8 | **订阅输出形式** | **只输出纯节点列表**（Clash/Mihomo `proxies:`、`sing-box` `outbounds`、Base64 URI + `Subscription-Userinfo` 流量/到期头），分流规则交由用户客户端自行管理 |
| 9 | **Phase 1 协议范围** | 聚焦核心三件套：**`VLESS-Reality`、`Hysteria2`、`Trojan`**（通过注册表扩展后续增量协议） |
| 10 | **技术栈选型** | Go（默认纯 Go 无 CGO `modernc.org/sqlite` WAL，接口预留 PostgreSQL） + React / TypeScript / Vite / Tailwind CSS / shadcn/ui（`go:embed` 打入中心节点单二进制） |

---

## 1. 项目愿景与四层架构定位

传统自建多节点代理体系往往割裂为 4 个独立工具：Certimate 管证书、Nginx UI 管反代/分流、S-UI 管单机 `sing-box`、Xboard 管多节点用户与订阅。本平台将这 4 层能力收敛为统一控制面与单一节点端二进制，打通一台 VPS 从**上线到提供服务**的端到端闭环：

1. **域名与证书层（吸收 Certimate 思路）**：统一管理 DNS 凭据与 ACME 账户，基于 `go-acme/lego` 自动签发/续期单域与泛域名证书（单张泛域名证书可同步分发至多国边缘节点），并通过可扩展 `DeployProvider` 默认推送至集群内节点（同时喂给 Nginx 与 `sing-box`），预留外部云厂商/CDN 分发槽位。
2. **边缘入口、反代与本机 DNS 层（吸收 Nginx UI + 本地递归 DNS 思路）**：统一管理各节点的 Nginx HTTP 站点（伪装站、WS/gRPC/XHTTP 反代）与 Stream 配置（443 端口 SNI 分流），落盘前执行锁控制、快照、配置校验（`nginx -t`）与失败自动回滚；可选启用仅监听 `127.0.0.1:53` 的本机纯递归 DNS（默认 **Unbound**，接口预留 Knot Resolver），使多国边缘节点天然保持同 IP / 同城解析一致性。
3. **代理内核与多网接入层（吸收 S-UI + 反向隧道思路）**：直接围绕 `sing-box` 内核编排 Inbound、链式 Outbound（中转/落地/WARP）与路由规则，提供清晰的驱动抽象层，支持用户凭据下发与实时流量采集；针对**无公网 IP 的国外住宅/NAT VPS**，支持 Agent 主动发起点对点加密反向代理隧道直连公网入口机，以及经由 Master 按需开启的反向 SSH / Web 终端运维。
4. **多机控制与用户订阅层（吸收 Xboard 思路）**：建立「机器（Machine）→ 物理入站（Inbound）→ 逻辑节点（Node）→ 用户分组（Group）→ 多格式订阅（含多国区域自动分组）」的完整多机管理模型，并隔离预留套餐、订单、支付网关与工单等商业化扩展域。

**目标体验（一键上线新节点）**：  
新购 VPS（公网边缘机或无公网住宅/NAT 机）安装单个 `agent` 二进制 → 自动反向连回 Master 登记上线 → 选择节点模板（域名/DNS 解析 → 泛域名证书 → Nginx 伪装/SNI → 本机 Unbound → `sing-box` 入站/出站或反向隧道映射）→ 绑定用户分组 → 立即进入所有已授权客户端的多国订阅列表。

---

## 2. 系统总体架构图

```mermaid
flowchart TB
  subgraph ControlPlane["控制面 Master (Go 单二进制 + 内嵌 Web UI)"]
    WebUI["Web 管理台 & Web PTY 运维终端"]
    API["Admin API / Subscription API / Agent Gateway"]
    ClusterHub["Cluster Hub (WS 控制信道 & 按需反向 SSH 通道)"]
    CertEngine["Cert Engine (ACME lego / Access / Deployer Registry)"]
    Compiler["Config Compiler (Nginx / Unbound / sing-box / Tunnel)"]
    SubEngine["Subscription Engine (多国分组 / sing-box / Clash / URI)"]
    Entitlement["EntitlementService & HookBus (商业化隔离网关)"]
    DB["SQLite WAL (默认) / PostgreSQL"]

    WebUI --> API
    API --> ClusterHub
    API --> CertEngine
    API --> Compiler
    API --> SubEngine
    Entitlement --> API
    ClusterHub --> DB
    CertEngine --> DB
    Compiler --> DB
    SubEngine --> DB
    Entitlement --> DB
  end

  subgraph VPS1["公网边缘/入口 VPS (如 US/JP/SG 等多国节点)"]
    Agent1["Agent 守护进程"]
    CertStore1["本地证书目录 (/etc/panel/certs)"]
    NginxMgr1["Nginx Manager (校验 & 原子回滚)"]
    DnsMgr1["DNSManager (Unbound 127.0.0.1:53)"]
    TunnelSrv1["Reverse Tunnel Server (127.0.0.1:20xxx)"]
    CoreDriver1["CoreDriver (sing-box)"]
    Nginx1["本机 Nginx (443 SNI / 反代)"]
    SingBox1["本机 sing-box"]

    Agent1 --> CertStore1
    Agent1 --> NginxMgr1
    Agent1 --> DnsMgr1
    Agent1 --> TunnelSrv1
    Agent1 --> CoreDriver1
    NginxMgr1 --> Nginx1
    CoreDriver1 --> SingBox1
    TunnelSrv1 -.->|"本地环回转发"| SingBox1
    CertStore1 -.-> Nginx1
    CertStore1 -.-> SingBox1
  end

  subgraph VPS2["无公网 IP 住宅/NAT VPS (CGNAT / 动态家宽 IP)"]
    Agent2["Agent 守护进程 (主动出站)"]
    TunnelCli2["Reverse Tunnel Client & 按需反向 SSH"]
    DnsMgr2["DNSManager (Unbound 127.0.0.1:53)"]
    CoreDriver2["CoreDriver (sing-box 落地)"]
    SshLocal2["本机 SSH (127.0.0.1:22)"]

    Agent2 --> TunnelCli2
    Agent2 --> DnsMgr2
    Agent2 --> CoreDriver2
    TunnelCli2 -.->|"仅限本机环回"| SshLocal2
  end

  ExternalDeploy["外部 DeployProvider 扩展 (Aliyun / Tencent / CF / SSH / Webhook)"]

  Agent1 <-->|"主动出站 WebSocket (Token/mTLS)"| ClusterHub
  Agent2 <-->|"控制面 + 按需 TTL 反向 SSH/PTY"| ClusterHub
  TunnelCli2 -->|"数据面: 点对点加密反向隧道 (不经过 Master)"| TunnelSrv1
  CertEngine -.->|"阶段 3 插件化扩展"| ExternalDeploy
```

---

## 3. 四大参考项目的吸收与取舍映射

四个仓库均保留在本地 `references/`（只读参考，已加入 `.gitignore`），本平台不做代码级硬拼装，而是做**能力对齐与去重整合**：

| 参考仓库 | 关键参考路径（`references/`） | 吸收的核心设计与机制 | 刻意舍弃 / 去重部分 |
| :--- | :--- | :--- | :--- |
| **alireza0/s-ui** | `core/box.go`, `core/inbound_users.go`, `core/tracker_session.go`, `service/config.go`, `service/inbounds.go`, `sub/` | 1. `sing-box` 配置组合、协议注册及 Inbound/Outbound/Route 编排模型；<br>2. 面向代理客户端的 JSON / Clash / URI 链接转换经验；<br>3. 按用户与标签追踪会话和流量的统计方式。 | 1. 舍弃其单机单 `*Box` 强绑定模型（`service/config.go` 全局 `corePtr`），改为 Master 统一编译、Agent 独立托管；<br>2. 舍弃其独立的登录鉴权与单机数据库模型。 |
| **cedar2025/Xboard** | `app/WebSocket/NodeWorker.php`, `app/Services/ServerService.php`, `app/Protocols/`, `app/Services/Plugin/HookManager.php`, `app/Http/Controllers/V2/` | 1. **Machine（物理机）与 Node（逻辑节点）**分离模型，支持同机多协议、中转映射、倍率与分组可见性；<br>2. 基于 WebSocket 的双向实时推送 + 版本/ETag 增量同步机制；<br>3. 面向多客户端的订阅适配清单（`SingBox` / `ClashMeta` / `Shadowrocket` / `Surge` 等）；<br>4. 插件生命周期 Hook 思想（`HookManager`）。 | 1. 舍弃 PHP/Laravel + Redis + Octane + Workerman 技术栈，统一以 Go 重写；<br>2. Phase 1~2 暂不引入订单、支付、优惠券、工单等重商业化实现，仅通过接口预留。 |
| **0xJacky/nginx-ui** | `internal/cluster/`, `internal/clustersync/`, `internal/nginx/`, `internal/site/`, `internal/stream/`, `internal/self_check/` | 1. **Nginx 配置原子化变更闭环**：加锁 → 旧配置快照 → 写入新配置 → `nginx -t` 校验 → `reload` → 失败自动恢复快照并重载旧配置；<br>2. HTTP 站点与 Stream（四层 SNI 分流）分离管理及模板机制；<br>3. 节点状态/健康自检设计。 | 1. 舍弃 Nginx UI 自身的 ACME/DNS 证书模块（统一收口到 Cert Engine，避免双套证书逻辑打架）；<br>2. 舍弃冗余的 LLM 聊天、Docker 管理、Web Terminal 等非核心外围功能（后续按需低优先级评估）。 |
| **certimate-go/certimate** | `internal/certacme/`, `internal/certmgmt/`, `internal/domain/access.go`, `internal/domain/provider.go`, `internal/workflow/` | 1. 基于 `go-acme/lego` 的 `DNS-01` / `HTTP-01` 签发器工厂注册表模式；<br>2. 凭据实体（`Access`）与部署目标（`DeployProvider`）彻底解耦的扩展模型；<br>3. 证书续期调度、失败告警与幂等重试逻辑。 | 1. Phase 1~2 舍弃内置 PocketBase 框架及复杂 DAG 工作流引擎（节点部署在平台内部通过声明式同步直接完成），先保留接口契约；<br>2. Phase 1~2 不内置上百个云厂商重型 SDK，减少二进制体积与依赖膨胀。 |

---

## 4. 关键架构决策（ADR 摘要）

### ADR-01：全 Go 技术栈与单一节点 Agent
- **决策**：Master 与 Agent 均采用 Go 语言开发（单仓库 Go Monorepo），前端 SPA（推荐 Vue3 或 React + TypeScript）构建后通过 `go:embed` 打入 Master 二进制；默认持久化采用 SQLite（WAL 模式），通过接口隔离支持切换 PostgreSQL。
- **理由**：S-UI、Nginx UI、Certimate 均为 Go 生态，可直接参考或复用成熟的 Go 基础设施库（如 `go-acme/lego`、标准 `sing-box` 模型）；每台 VPS 仅需部署一个无外部运行时依赖的轻量 Agent 二进制，运维成本最低。

### ADR-02：Agent 主动出站长连接 + 声明式 Desired State
- **决策**：Agent 启动后主动向 Master 发起出站 WebSocket 连接（携带 Machine Token，生产环境建议套 HTTPS/WSS 或 mTLS），而不是由 Master 主动请求 VPS 开放管理端口。Master 下发包含版本号（`desired_version`）的**声明式目标状态（Desired State）**，Agent 幂等对账并回报执行结果（`applied_version`）。
- **理由**：
  1. 兼容 NAT VPS、无公网入站端口的纯落地机或防火墙严格受限节点；
  2. 断线重连后只需比对版本号即可完成全量补偿同步，避免指令丢失导致配置漂移；
  3. **本地自治原则**：Agent 将最近一次成功生效的证书、Nginx 配置与 `sing-box` 配置持久化在本地，即使 Master 临时离线或重启，所有 VPS 的反代与代理转发依然正常运行不中断。

### ADR-03：Nginx 原子化变更与自动回滚
- **决策**：借鉴 Nginx UI 的核心保护链路，Agent 侧任何涉及 Nginx HTTP 或 Stream 配置的写入必须串行进入同一 `ApplyLock`，严格执行：`Snapshot → Render/Write → nginx -t → reload → (若失败) Restore Snapshot + reload`。
- **理由**：在生产节点上如果下发了语法错误或引用了缺失证书的配置，未加保护直接重载会导致整机 Web/443 入口瘫痪；原子回滚保障单次异常变更不影响存量可用性。

### ADR-04：`sing-box` 驱动抽象（`CoreDriver`）—— 进程隔离优先，预留内嵌扩展
- **决策**：定义统一的 `CoreDriver` 接口管理 `sing-box` 生命周期（`ApplyConfig`、`Reload`、`Stats`、`Status`、`Stop`）。**MVP 默认实现 `ProcessDriver`（由 Agent 托管独立的 `sing-box` 子进程，通过 Clash API / gRPC / stats 接口采集流量与连接状态）**；同时保留 `EmbeddedDriver`（直接内嵌 `sing-box` `*Box`）作为后续可选实现。
- **权衡分析**：
  - **为什么默认用托管子进程而不是直接内嵌？**
    1. **故障隔离（核心诉求）**：`sing-box` 在高并发或特定协议异常下若发生 OOM 或 panic，只会重启代理子进程，**不会拖垮宿主机上的 Agent 控制进程**，否则控制面失联只能 SSH 救机；
    2. **升级与交叉编译极简**：可独立热替换 `sing-box` 官方二进制（轻松支持最新实验协议与不同 CPU 架构），避免 Master/Agent 仓库被重型 `sing-box` 全量依赖树与大量 build tags 拖慢构建。
  - **接口层预留什么？** `CoreDriver` 对上层屏蔽重启细节，若未来针对高密度动态加减用户需要“零断开连接热更新用户凭据”，可在无需重构控制面的前提下实现 `EmbeddedDriver` 替换。

### ADR-05：证书分发与商业化能力的双槽位隔离
- **决策**：
  1. **证书部署槽位**：定义 `DeployProvider` 接口（`ID()`, `Validate()`, `Deploy(ctx, certPEM, keyPEM, meta)`）。默认内置 `ClusterAgentDeployer`（直接通过 Cluster Hub 推给目标 `machines` 落盘并触发关联 Nginx/`sing-box` 重载）；Phase 3 通过同一接口注册 `Aliyun`、`TencentCloud`、`Cloudflare`、`SSH`、`Webhook` 等外部目标。
  2. **商业化隔离槽位**：核心域（`users`、`user_groups`、`nodes`）绝不直接依赖订单或支付表；定义独立的 `EntitlementService`（权益发放与回收入口）与异步 `HookBus`（发布 `UserCreated`、`TrafficExceeded`、`NodeOffline`、`CertRenewed` 等领域事件）。未来 Phase 4 商业化模块只能通过调用 `EntitlementService` 来变更用户所属分组、流量配额与到期时间。

### ADR-06：无公网 IP 住宅/NAT 节点的“控数分离”反向接入与按需反向 SSH
- **决策**：针对无公网入站端口、处于 CGNAT 或动态住宅 IP 下的国外 VPS，全部复用单个 Go `agent` 完成两种隔离的反向链路，**不额外堆砌 `frp`/`autossh` 多套组件**：
  1. **控制面与运维面（经过 Master）**：住宅/NAT 节点的 Agent 保持对 Master 的主动出站 WebSocket 长连接。管理员需要排查机器时，可在后台按需开启**限时（TTL 自动过期）的 Web PTY 终端或临时反向 SSH TCP 转发**（仅允许指向目标机本机 `127.0.0.1:22`，默认关闭并记录审计日志），彻底解决无公网 IP 的 SSH 维护问题。
  2. **代理数据面（点对点直连公网入口机，严禁绕行 Master）**：若代理流量也经过 Master 转发，会立刻打满自建主控机（尤其是本地 PVE 或小带宽主控）的带宽并暴露主控位置。因此 Master 只负责**下发隧道拓扑编排**：由住宅/NAT 节点的 Agent 主动向指定的**公网入口 VPS Agent** 发起加密多路复用反向隧道（`TLS/WSS + yamux/smux`，可复用入口机 Nginx 的 443 端口路径分流）。隧道在公网入口机侧映射为本地环回端口（如 `127.0.0.1:20xxx`），入口机 `sing-box` 将其作为 `outbound`（用于特定 AI/高风控域名分流或专用落地节点）。即使住宅机 IP 频繁变动或掉线重连，客户端订阅始终稳定指向公网入口机。
  3. **安全护栏**：数据面反向隧道在住宅机侧严格白名单限制仅可访问本机 `sing-box` 监听端口（禁止扫描住宅内网）；SSH 运维通道严格限定 `127.0.0.1:22` 且强制 TTL 自动熔断。

### ADR-07：多国边缘节点本机纯递归 DNS 与跨国落地解析原则
- **决策**：
  1. **本机纯递归 DNS（`DNSManager`，默认 Unbound）**：Agent 内置可选 `DNSManager` 模块，默认管理 **Unbound**（接口层预留 Knot Resolver 驱动），配置强制锁死仅监听 `127.0.0.1:53`（严禁对公网开放 53 端口以防 DNS 放大攻击），启用 `qname-minimisation`、`prefetch`、小内存安全缓存上限（如 32MB）与与代理出口一致的 IPv4/IPv6 协议栈策略，并复用 `unbound-checkconf` 原子校验与自动回滚机制。各国家边缘节点使用同一套配置模板即可自动完成本国就近递归，消除公共 DNS 跨区漂移。
  2. **跨国中转/反向落地解析原则**：当公网入口机（如香港/新加坡/美国机房）通过 `outbound` 或反向隧道将流量转给另一国家的落地机（如美国住宅机）时，入口机 `sing-box` 必须通过 `sniff` 保留原始域名转发，**严禁在入口机提前解析成 IP 后再转发**，确保最终 DNS 解析在**末端落地机本机的 `127.0.0.1:53`** 执行，避免 CDN 地域错配与风控不一致。
  3. **多国订阅自动编排**：`Subscription Engine` 依据 `machines.region`（ISO 国家码）与 `nodes.tags` 自动为 Clash / sing-box 客户端生成按国家/地区归类、自动测速与 AI 纯净落地专用策略组。

---

## 5. 推荐工程目录结构

```text
自建代理面板整合/
├── cmd/
│   ├── edgelink-server/        # EdgeLink 中心节点入口（单端口 HTTP/WS + 调度器 + 内嵌 Web UI）
│   └── edgelink-agent/         # EdgeLink 边缘节点入口（systemd 裸机守护进程）
├── internal/
│   ├── domain/                 # 核心领域模型与接口契约（Machine/Node/User/Cert/Tunnel/Entitlement）
│   ├── pkg/
│   │   ├── protocol/           # 中心 <-> 边缘 通信协议定义（帧格式、版本、隧道/运维消息）
│   │   └── crypto/             # AES-256-GCM 加密、Token 哈希、TOTP 2FA 与 Reality X25519 密钥对
│   ├── server/
│   │   ├── store/sqlite/       # 纯 Go SQLite (WAL) 存储实现与幂等迁移（预留 PostgreSQL）
│   │   ├── cluster/            # WebSocket 连接管理、心跳、Desired State 下发与反向运维代理
│   │   ├── cert/               # ACME(lego) 引擎、Access/Challenge/Deployer 注册表（Phase 2）
│   │   ├── compiler/           # sing-box 核心三件套编译器（Phase 2 扩展 Nginx/Unbound）
│   │   ├── sub/                # 纯节点列表订阅渲染器（Clash proxies / sing-box outbounds / Base64 URI）
│   │   ├── api/                # 单端口 HTTP 网关（/agent/ws, /sub/{token}, {ADMIN_PATH}/api/*）
│   │   └── entitlement/        # 权益网关 & HookBus（预留商业化接入边界）
│   └── agent/
│       ├── client/             # 出站 WS 长连接、断线重连与本地 state.json 自治快照
│       ├── certstore/          # 证书原子落盘与权限控制（Phase 2）
│       ├── nginx/              # Nginx 配置读写、ApplyLock、快照、nginx -t 与回滚（Phase 2）
│       ├── dnsmgr/             # 本机纯递归 DNS 托管（默认 Unbound + 校验回滚，预留 Knot）
│       ├── tunnel/             # WireGuard/TLS-WSS 反向隧道兜底 & 按需 TTL 反向 SSH/PTY
│       ├── coredriver/         # CoreDriver 接口与 ProcessDriver（sing-box 子进程托管）
│       └── telemetry/          # CPU/内存/连接数/上下行流量采集上报
├── web/                        # 前端管理台（React + TS + Vite + Tailwind + shadcn/ui，go:embed 内嵌）
├── scripts/                    # 边缘节点裸机一键安装脚本 & systemd 单元模板
├── docs/                       # 架构、数据模型与路线图文档
├── references/                 # 4 个参考仓库（只读，已加入 .gitignore）
├── go.mod
└── .gitignore
```
