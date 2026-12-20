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

1. 在管理后台 **基础设施 -> 边缘服务器 -> 新增边缘服务器**，创建后弹出的「边缘服务器接入凭证」窗口里点 **复制安装命令**（一次性 `MACHINE_TOKEN` 已包含在命令里，只显示这一次）。
2. 在边缘 VPS（需已安装 `nftables` 或 `iptables`，有 `curl` 或 `wget`）以 `root` 粘贴执行。中心节点运行正式发布版本（如 `v0.6.11`）时，复制出的是一条完整命令：从 GitHub 发布页下载**与中心节点同版本**的 `install-agent.sh`，再安装同版本、对应 `amd64`/`arm64` 的 `edgelink-agent` 与内置 `with_v2ray_api` 的 `sing-box`。脚本下载失败时不会执行任何安装步骤：

```bash
curl -fsSL -o install-agent.sh https://github.com/<OWNER>/<REPO>/releases/download/<vX.Y.Z>/install-agent.sh || wget -O install-agent.sh https://github.com/<OWNER>/<REPO>/releases/download/<vX.Y.Z>/install-agent.sh && sh install-agent.sh --server https://panel.example.com --token <你的MACHINE_TOKEN> --github-repo <OWNER>/<REPO> --version <vX.Y.Z> --install-singbox
```

- 非 root 用户先执行 `sudo -i` 再粘贴。
- 中心节点不是正式发布版本（开发构建、版本未知），或者发布仓库配置 `RELEASE_REPO` 不是 `owner/repo` 形式（例如误填成 `https://github.com/owner/repo`）时，窗口会如实说明是哪种原因，只给出 `sh install-agent.sh --server … --token …`，需要先自行把 `install-agent.sh` 放到当前目录，并按需追加 `--github-repo`、`--version`、`--install-singbox`。
- 边缘 VPS 连不上 GitHub 时：在其他电脑从发布页下载 `install-agent.sh`、`edgelink-agent-linux-<架构>`、`sing-box-linux-<架构>`，上传到同一目录后执行 `install -m 0755 sing-box-linux-<架构> /usr/local/bin/sing-box`，再执行 `sh install-agent.sh --server … --token … --local-bin ./edgelink-agent-linux-<架构>`。
- 如果你的 GitHub 仓库是 **Private**，一键命令无法匿名下载脚本；请手动下载 `install-agent.sh`，并追加 `--github-token <READ_PACKAGES_PAT>`（或导出环境变量 `GITHUB_TOKEN`）。
- 如需升级边缘服务器到指定版本，重新运行并加上 `--version v0.1.1` 即可，原有 `/var/lib/edgelink-agent/state.json` 会被保留。
- 查看运行日志：`journalctl -u edgelink-agent -f`。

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
