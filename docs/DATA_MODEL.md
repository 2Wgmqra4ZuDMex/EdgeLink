# EdgeLink 数据模型与通信协议设计（DATA_MODEL）

> 本文档定义 **EdgeLink** 四大限界上下文的持久化实体关系、核心字段设计，以及中心节点（`edgelink-server`）与边缘节点（`edgelink-agent`）之间的双向通信协议模型。

---

## 1. 核心实体关系图（ER Diagram）

系统在数据层严格划分为 4 个限界上下文：
1. **基础设施域（Infra）**：`machines`、`access_credentials`、`certificates`、`cert_deployments`、`nginx_configs`
2. **代理编排域（Proxy）**：`inbounds`、`outbounds`、`route_rules`、`reverse_tunnels`、`nodes`（逻辑订阅节点与物理入站解耦）
3. **用户与订阅域（User & Sub）**：`users`、`user_groups`、`group_nodes`、`traffic_logs`、`subscription_tokens`
4. **预留商业化域（Reserved Commerce, Phase 4）**：`plans`、`orders`、`payment_gateways`、`entitlement_grants`（仅通过授权流水写入 `users`）

```mermaid
erDiagram
  machines ||--o{ nginx_configs : "hosts"
  machines ||--o{ inbounds : "runs"
  machines ||--o{ outbounds : "runs"
  machines ||--o{ route_rules : "runs"
  machines ||--o{ cert_deployments : "receives"
  machines ||--o{ reverse_tunnels : "entry_for"
  machines ||--o{ reverse_tunnels : "target_of"

  access_credentials ||--o{ certificates : "challenges_dns"
  access_credentials ||--o{ cert_deployments : "deploys_external"
  certificates ||--o{ cert_deployments : "deployed_by"
  certificates ||--o{ nginx_configs : "secures"
  certificates ||--o{ inbounds : "secures"

  inbounds ||--o{ reverse_tunnels : "terminates_at"
  inbounds ||--o{ nodes : "exposed_as"
  outbounds ||--o{ nodes : "routes_via"

  user_groups ||--o{ users : "contains"
  user_groups ||--o{ group_nodes : "authorizes"
  nodes ||--o{ group_nodes : "visible_to"

  users ||--o{ subscription_tokens : "owns"
  users ||--o{ traffic_logs : "records"
  nodes ||--o{ traffic_logs : "attributes"

  plans ||--o{ orders : "purchased_in"
  payment_gateways ||--o{ orders : "settles"
  users ||--o{ orders : "places"
  orders ||--o{ entitlement_grants : "triggers"
  users ||--o{ entitlement_grants : "receives"
  user_groups ||--o{ entitlement_grants : "targets"
```

---

## 2. 核心表字段与设计要点

> 加密规范：所有敏感凭据（`access_credentials.secret_enc`、`certificates.private_key_enc`、`machines.token_hash`、Reality 私钥等）均使用 Master 主密钥（`MASTER_SECRET`）经 **AES-256-GCM** 加密存储，禁止明文落库与接口回显。

### 2.1 基础设施域（Infra Context）

| 表名 | 核心字段 | 设计说明 |
| :--- | :--- | :--- |
| **`machines`** | `id`, `name`, `region` (ISO 国家码如 `US`/`JP`/`SG`/`DE`), `public_ip`, `network_mode` (`public`/`nat_reverse`), `edge_443_mode` (`nginx_stream_sni`/`singbox_direct`), `dns_mode` (`system`/`unbound_local`/`knot_local`), `ops_ssh_enabled` (bool), `token_hash`, `status` (`online`/`offline`), `capabilities` (JSON: nginx/sing-box/unbound 版本), `desired_version` (int64), `applied_version` (int64), `last_error`, `last_seen_at`, `telemetry_json` | 物理 VPS 节点。`edge_443_mode` 控制公网机采用 Nginx 443 SNI 分流或 `sing-box` 直占 443；`network_mode=nat_reverse` 标识无公网 IP 住宅/NAT 机；`ops_ssh_enabled` 控制按需限时反向 SSH 权限；`desired_version`/`applied_version` 实现声明式最终一致。 |
| **`access_credentials`** | `id`, `name`, `provider_type` (`cloudflare`/`aliyun`/`tencent`/etc.), `secret_enc` (AES-GCM), `created_at` | 借鉴 Certimate `Access`，同时服务于 DNS-01 自动验证、一键节点 DNS 解析写入与 Phase 3 外部云厂商证书分发。 |
| **`certificates`** | `id`, `domains` (JSON array), `sans_hash`, `acme_provider`, `challenge_type` (`dns-01`/`http-01`), `access_id` (FK nullable), `cert_pem`, `private_key_enc`, `issuer`, `not_before`, `not_after`, `auto_renew`, `last_renew_error`, `status` | 全平台唯一证书源（消除 Nginx UI 与 Certimate 重复签发）。同一张泛域名证书可同时关联多台 `machines` 的 Nginx 与 `sing-box`。 |
| **`cert_deployments`** | `id`, `certificate_id` (FK), `deployer_type` (`cluster-agent`/`aliyun-cdn`/`webhook`...), `target_machine_id` (FK nullable), `target_path_cert`, `target_path_key`, `access_id` (FK nullable), `config_json`, `last_deployed_version`, `status`, `last_error` | 默认 `cluster-agent` 模式直接将证书绑定到集群中某台 VPS 落盘路径，并可串联触发 Nginx/`sing-box` 重载。 |
| **`nginx_configs`** | `id`, `machine_id` (FK), `kind` (`http_site`/`stream_sni`/`snippet`), `name`, `domains` (JSON), `listen_ports` (JSON), `certificate_id` (FK nullable), `template_id`, `template_vars_json`, `raw_content`, `enabled`, `version` | 管理单台 VPS 上的 HTTP 反代/伪装站与 Stream 443 SNI 分流；支持模板渲染或高级模式原始配置，由 Agent 原子校验与回滚。 |

### 2.2 代理编排域（Proxy Context）

> 关键设计：**物理入站（`inbounds`）与逻辑节点（`nodes`）彻底解耦**。  
> 原因：一台 VPS 的物理入站（如 `127.0.0.1:10086` 的 VLESS-WS，或住宅机上的本地端口）在客户端订阅里可能需要以“中转/公网入口机 IP + 443 TLS + Nginx 反代域名”对外暴露；或者同一个物理入站按不同倍率/备注拆分给不同用户组。

| 表名 | 核心字段 | 设计说明 |
| :--- | :--- | :--- |
| **`inbounds`** | `id`, `machine_id` (FK), `tag`, `protocol` (`vless`/`hysteria2`/`trojan`/`shadowsocks`/`anytls`...), `listen`, `listen_port`, `tls_mode` (`none`/`acme_cert`/`reality`), `certificate_id` (FK nullable), `transport_json`, `settings_json`, `enabled`, `version` | 描述运行在某台 `machine` 上真实的 `sing-box` 入站监听参数。支持引用 `certificates` 表自动挂载最新证书路径，或自动管理 Reality 密钥对。 |
| **`outbounds`** | `id`, `machine_id` (FK), `tag`, `type` (`direct`/`block`/`socks`/`vless`/`wireguard`/`selector`...), `detour_outbound_id` (FK self), `settings_json`, `enabled` | 支持在同一台机器上定义直出、WARP、指向远端落地机的链式出站（`detour`），或指向入口机本地反向隧道出口 `127.0.0.1:<entry_local_port>`。 |
| **`route_rules`** | `id`, `machine_id` (FK), `priority`, `match_json` (`inbound`/`domain`/`geosite`/`geoip`...), `outbound_tag`, `enabled` | 将指定 `inbound` 或目标域名流量导向特定 `outbound`（例如普通流量直出、AI/高风控域名经反向隧道导流至美国住宅落地机）。 |
| **`reverse_tunnels`** | `id`, `name`, `entry_machine_id` (FK), `target_machine_id` (FK), `transport` (`wireguard`/`wss_yamux`), `entry_listen_endpoint` (如 `wg://entry:51820` 或 `wss://entry.domain/tunnel/t1`), `entry_local_port` (int), `target_inbound_id` (FK), `secret_enc` (AES-GCM), `status`, `latency_ms`, `last_connected_at`, `enabled` | **无公网 IP 住宅/NAT 节点数据面隧道**。优先使用 `sing-box` 原生 `wireguard` 反向互连；若住宅网络封禁 UDP，自动降级至 `wss_yamux`（流量直连入口机，不经过中心节点）。 |
| **`nodes`** | `id`, `name`, `inbound_id` (FK), `entry_machine_id` (FK nullable, 中转入口机), `server_addr`, `server_port`, `sni`, `host_header`, `tls_enabled`, `rate` (流量倍率, float), `sort_order`, `tags` (JSON), `extra_params_json`, `visible` | **面向订阅的逻辑节点**。决定客户端最终看到的地址、端口、SNI、倍率与排序；与物理 `inbounds` 1:N 映射，完美覆盖“Nginx SNI 反代 + 内网 `sing-box` 端口”以及“公网入口 + 反向隧道住宅落地”场景。 |

### 2.3 用户与订阅域（User & Subscription Context）

| 表名 | 核心字段 | 设计说明 |
| :--- | :--- | :--- |
| **`user_groups`** | `id`, `name`, `default_traffic_limit_bytes`, `reset_strategy` (`monthly`/`fixed_day`/`none`), `speed_limit_mbps`, `device_limit`, `remark` | 权限与资源边界。一组用户共享同一组授权节点与默认配额策略。 |
| **`users`** | `id`, `username`, `email`, `password_hash`, `role` (`admin`/`member`), `group_id` (FK), `uuid` (代理通用 UUID/密钥), `sub_token` (订阅令牌), `traffic_used_up`, `traffic_used_down`, `traffic_limit_bytes`, `expired_at`, `banned`, `created_at` | 核心用户身份。只感知自己的 `group_id`、流量额度与有效期，**不直接耦合任何订单/支付字段**。 |
| **`group_nodes`** | `group_id` (FK), `node_id` (FK) | 多对多授权表，控制分组在订阅中可见及可连的逻辑节点。 |
| **`subscription_tokens`** | `id`, `user_id` (FK), `token_hash`, `name`, `client_hint`, `last_used_at`, `revoked_at` | 支持多订阅链接或独立撤销（兼容 `users.sub_token` 主令牌及扩展多令牌）。 |
| **`traffic_logs`** | `id`, `user_id` (FK), `node_id` (FK nullable), `machine_id` (FK), `upload_bytes`, `download_bytes`, `rate_applied`, `recorded_at` | 按上报周期写入（或聚合归档），同时记录原始字节与按 `nodes.rate` 折算后的计费流量。 |

### 2.4 预留商业化扩展域（Reserved Commerce Context, Phase 4）

> Phase 1~3 暂不创建或保持未启用状态；表结构在架构期先对齐边界：

| 表名 | 核心字段 | 设计说明 |
| :--- | :--- | :--- |
| **`plans`** | `id`, `name`, `group_id` (FK), `traffic_limit_bytes`, `reset_strategy`, `duration_days`, `price_cents`, `currency`, `visible` | 套餐定义，绑定目标 `user_groups`。 |
| **`payment_gateways`** | `id`, `driver` (`stripe`/`alipay`/`epay`/`usdt`...), `name`, `config_enc`, `enabled` | 插件化支付网关配置。 |
| **`orders`** | `id`, `trade_no`, `user_id` (FK), `plan_id` (FK), `gateway_id` (FK), `amount_cents`, `status` (`pending`/`paid`/`cancelled`/`refunded`), `paid_at` | 交易订单生命周期，与代理内核零耦合。 |
| **`entitlement_grants`** | `id`, `user_id` (FK), `source_type` (`order`/`manual`/`giftcard`), `source_id`, `group_id`, `delta_bytes`, `extend_days`, `applied_at` | **商业化与核心域之间的唯一写入桥梁**：`EntitlementService` 依据此流水变更 `users` 的分组、配额与过期时间，保证可审计与可幂等重放。 |

---

## 3. Master ↔ Agent 协议消息模型

Master 与 Agent 之间基于单条出站 WebSocket 传输 JSON 消息帧（预留后续切换 Protobuf 的版本字段 `proto_version`），所有帧统一封装为以下信封结构：

```json
{
  "id": "msg_01J...",
  "type": "sync.desired_state",
  "ts": 1795932000,
  "machine_id": "m_hk01",
  "payload": {}
}
```

### 3.1 核心消息类型清单

| 消息 `type` | 方向 | 核心 Payload | 行为语义 |
| :--- | :--- | :--- | :--- |
| **`auth.hello`** | Agent → Master | `machine_token`, `agent_version`, `hostname`, `os`, `arch`, `nginx_version`, `singbox_version`, `applied_version` | 建连首帧认证并上报本机运行时能力与当前已生效配置版本号。 |
| **`auth.welcome`** | Master → Agent | `machine_id`, `heartbeat_interval_sec`, `need_full_sync` | 认证通过；若 `applied_version < desired_version` 则紧接着下发最新全量期望状态。 |
| **`heartbeat.telemetry`** | Agent → Master | `cpu_pct`, `mem_used_bytes`, `mem_total_bytes`, `uptime_sec`, `nginx_alive`, `singbox_alive`, `active_conns`, `applied_version` | 周期性心跳与健康指标；用于 Master 实时展示面板监控并检测状态漂移。 |
| **`sync.desired_state`** | Master → Agent | `desired_version`, `certs[]` (`id`, `cert_pem`, `key_pem`, `path_cert`, `path_key`, `sha256`), `nginx` (`sites[]`, `streams[]`, `snippets[]`, `reload_policy`), `dns` (`mode`, `config_text`, `listen_addr`, `sha256`), `tunnels[]` (`id`, `role` (`client`/`server`), `endpoint`, `local_port`, `target_addr`, `secret`), `singbox` (`config_json`, `sha256`) | **核心声明式下发帧**。包含该节点所需的完整证书、Nginx 文件、本机纯递归 DNS（Unbound）、点对点反向隧道拓扑及编译好的 `sing-box` JSON。Agent 对比摘要哈希决定跳过、局部更新或原子重载。 |
| **`apply.result`** | Agent → Master | `desired_version`, `status` (`applied`/`partial_failed`/`rolled_back`), `steps` (`certs`, `nginx`, `dns`, `tunnels`, `singbox` 各阶段耗时与状态), `error_message` | Agent 执行完毕后回传结果；若 `nginx -t` 或 `unbound-checkconf` / `reload` 失败，明确回报 `rolled_back` 及原始报错日志。 |
| **`traffic.report`** | Agent → Master | `window_start`, `window_end`, `records[]` (`user_uuid`, `inbound_tag`, `up_bytes`, `down_bytes`) | Agent 从 `CoreDriver` 采集的增量流量按窗口期上报；Master 收到 `ack` 后 Agent 才清零本地增量游标，防止丢账或重复扣费。 |
| **`control.action`** | Master → Agent | `action` (`reload_nginx`/`restart_singbox`/`reload_dns`/`check_status`/`upgrade_agent`), `request_id` | 运维手动触发的即时控制动作，结果通过对应 `control.ack` 返回。 |
| **`ops.session_open`** / **`ops.session_close`** | 双向（Master ↔ Agent） | `session_id`, `mode` (`web_pty`/`reverse_ssh_tcp`), `target_addr` (强制仅限 `127.0.0.1:22`), `ttl_sec`, `operator_id` | **无公网 IP 机器按需运维信道**。默认关闭，由管理员在控制台显式触发开启；携带强制超时 TTL，到期后 Agent 自动断开本地 `127.0.0.1:22` 转发并记录审计日志。 |

### 3.2 断网与本地自治约束

1. Agent 在每次 `sync.desired_state` 校验并生效成功后，将最新状态快照写入本地安全目录（如 `/var/lib/panel-agent/state.json` 及受限权限 `0600` 的证书文件）。
2. 当 Master 不可达或重连中时，Agent 仅按退避策略重连，**绝不清空或停掉本机正在运行的 Nginx 与 `sing-box`**，并将未确认的 `traffic.report` 暂存本地环形缓冲队列，待恢复连接后补报。
