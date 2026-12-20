# EdgeLink 生产部署与 GHCR 发版指南

本目录提供基于 **GitHub Container Registry (GHCR) + Caddy 自动 HTTPS** 的中心节点生产编排，配合 **GitHub Releases + 裸机 `systemd`** 部署边缘服务器。

---

## 1. 推送代码到 GitHub 并触发发版

1. 在 GitHub 创建一个新仓库（建议 Public，拉取镜像和下载 Release 二进制无需额外鉴权；若使用 Private，见下方私有仓库说明）。
2. 在本地项目根目录执行初始化并推送：

```bash
git init
git add .
git commit -m "feat: initial EdgeLink release"
git branch -M main
git remote add origin https://github.com/<你的用户名>/<仓库名>.git
git push -u origin main
```

3. 打版本标签触发 GitHub Actions（`.github/workflows/release.yml`）自动跑单测、发布双架构二进制到 GitHub Releases，并推送 `linux/amd64` + `linux/arm64` 多架构镜像到 GHCR：

```bash
git tag v0.1.0
git push origin v0.1.0
```

4. **检查 GHCR 包可见性（重要）**：
   - 发版 Workflow 跑完后，进入 GitHub 个人/组织主页的 **Packages**；
   - 找到 `edgelink-server` 和 `edgelink-agent`；
   - 如果仓库是 Private 或者 GHCR 默认设为私有，可在 Package Settings 中将包权限切换为 **Public**，或与你的仓库关联后使用 PAT 拉取：
     ```bash
     echo "<GITHUB_PAT>" | docker login ghcr.io -u <你的GitHub用户名> --password-stdin
     ```

---

## 2. 中心节点部署（Docker Compose + Caddy HTTPS）

前提：已安装 Docker / Docker Compose，且 `PANEL_DOMAIN` 域名已解析到当前中心 VPS（开放 80/443 端口）。

```bash
mkdir -p /opt/edgelink && cd /opt/edgelink
# 下载生产编排文件（将 <OWNER>/<REPO> 替换为你的仓库）
curl -fsSLO https://raw.githubusercontent.com/<OWNER>/<REPO>/main/deploy/prod/docker-compose.yml
curl -fsSLO https://raw.githubusercontent.com/<OWNER>/<REPO>/main/deploy/prod/Caddyfile
curl -fsSL https://raw.githubusercontent.com/<OWNER>/<REPO>/main/deploy/prod/.env.example -o .env
```

编辑 `.env`（至少修改 `GHCR_OWNER`、`PANEL_DOMAIN`、`ADMIN_PATH` 和 `MASTER_SECRET`）：

```bash
# 生成 32 字节随机 MASTER_SECRET：
openssl rand -hex 32
```

启动中心节点：

```bash
docker compose up -d
docker compose ps
```

首次访问 `https://<你的域名><ADMIN_PATH>`（例如 `https://panel.example.com/panel-change-me`）创建管理员账号；其余未匹配路径均返回隐身 `404`。

### 中心节点升级

```bash
cd /opt/edgelink
docker compose pull
docker compose up -d
```

SQLite 数据位于 `edgelink_server_data` 持久化卷中，升级不会丢失数据（请务必保持 `.env` 中的 `MASTER_SECRET` 不变）。

---

## 3. 边缘服务器部署（裸机 systemd + sing-box）

推荐在边缘 VPS 上直接运行裸机 `systemd`，性能损耗最低且原生兼容 `nftables`/`iptables` 的 Hysteria2 端口跳跃规则。

1. 在管理后台 **基础设施 -> 边缘服务器 -> 新增边缘节点**，复制一次性 `MACHINE_TOKEN`。
2. 在边缘 VPS（需已安装 `nftables` 或 `iptables`）以 `root` 执行一键安装（自动从 GitHub Releases 下载对应 `amd64`/`arm64` 的 `edgelink-agent` 与内置 `with_v2ray_api` 的 `sing-box`）：

```bash
curl -fsSL https://raw.githubusercontent.com/<OWNER>/<REPO>/main/scripts/install-agent.sh -o install-agent.sh
sudo sh install-agent.sh \
  --server https://panel.example.com \
  --token <你的MACHINE_TOKEN> \
  --github-repo <OWNER>/<REPO> \
  --install-singbox
```

- 如果你的 GitHub 仓库是 **Private**，追加 `--github-token <READ_PACKAGES_PAT>`（或导出环境变量 `GITHUB_TOKEN`）。
- 如需升级边缘服务器到指定版本，重新运行并加上 `--version v0.1.1` 即可，原有 `/var/lib/edgelink-agent/state.json` 会被保留。
- 查看运行日志：`journalctl -u edgelink-agent -f`。

### 用过「本机递归」的机器：卸载前先还原 DNS

有些机器的系统会让 Unbound 把查询转发给上游 DNS：服务商镜像里的 openresolv（例如新泽西-001），或 Debian 的 `resolvconf` 软件包。边缘节点选用本机递归时会关掉这条转发联动，并把系统解析（`/etc/resolv.conf`）指回机器原来的上游 DNS：

- 对 openresolv：注释掉 `/etc/resolvconf.conf` 里的 `unbound_conf=` 一行，并把它生成的 `/etc/unbound/unbound.conf.d/resolvconf_resolvers.conf` 移到备份目录。
- 对 Debian `resolvconf`：在 `/etc/default/unbound` 写入 `USE_RESOLVCONF_FORWARDS=false`。
- 两种都会在 `/etc/default/unbound` 写入 `RESOLVCONF=false`，再执行 `resolvconf -d lo.unbound`。只有系统还有其他上游记录时才这样做，否则保持不变。

原文件备份在 `/var/lib/edgelink-agent/dns-resolver-link/`，`state.json` 记录改了哪些文件。边缘节点本机日志里有一行 `dns: Unbound now does its own recursion: turned off the … forwarding link`。

**推荐做法：卸载前先在面板把这台机器改成「跟随系统 DNS」**，等配置应用成功。边缘节点会删除自己的 `zz-edgelink.conf`，按备份原样还原上面的文件，重新登记 `lo.unbound`，然后删除备份目录。之后再卸载。

卸载脚本发现备份目录还在时会提醒；加 `--purge` 时也会保留这个目录。如果边缘节点已经卸载，可以用 root 手动还原（先 `cat /var/lib/edgelink-agent/dns-resolver-link/state.json`，只还原里面列出的文件）：

```bash
B=/var/lib/edgelink-agent/dns-resolver-link/files
# openresolv：还原 resolvconf.conf 和被移走的转发文件
[ -f $B/etc_resolvconf.conf ] && install -m 0644 $B/etc_resolvconf.conf /etc/resolvconf.conf
[ -f $B/etc_unbound_unbound.conf.d_resolvconf_resolvers.conf ] && \
  install -m 0644 $B/etc_unbound_unbound.conf.d_resolvconf_resolvers.conf /etc/unbound/unbound.conf.d/resolvconf_resolvers.conf
# /etc/default/unbound：原来有就用备份覆盖，原来没有（state.json 里 existed 为 false）就删掉
if [ -f $B/etc_default_unbound ]; then install -m 0644 $B/etc_default_unbound /etc/default/unbound; else rm -f /etc/default/unbound; fi
# 边缘节点自己的 Unbound 配置，卸载脚本不会删
rm -f /etc/unbound/unbound.conf.d/zz-edgelink.conf
systemctl reload unbound
# state.json 里 deregistered 为 true：把 127.0.0.1 重新登记回系统解析
/usr/libexec/unbound-helper resolvconf_start
# 否则，Debian resolvconf 机器执行这一条，让 Unbound 重新拿到转发
resolvconf -u
rm -rf /var/lib/edgelink-agent/dns-resolver-link
```

用 `install -m 0644`，不要用 `cp -a`：备份副本的权限是 0600，Unbound 重载时以 `unbound` 用户读配置，0600 的转发文件会读不到。

---

## 4. 备选：容器化部署边缘节点

如果某些场景确实需要以容器形式运行边缘服务器，可使用 GHCR 的 `edgelink-agent` 镜像：

```bash
docker run -d --name edgelink-agent --restart unless-stopped \
  --network host \
  --cap-add NET_ADMIN --cap-add NET_RAW \
  -e SERVER_URL="https://panel.example.com" \
  -e MACHINE_TOKEN="<你的MACHINE_TOKEN>" \
  -v edgelink_agent_state:/var/lib/edgelink-agent \
  ghcr.io/<OWNER>/edgelink-agent:latest
```
