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

### 用过「本机递归」的机器：卸载前先还原 DNS

有些机器的系统会让 Unbound 把查询转发给上游 DNS：服务商镜像里的 openresolv（例如新泽西-001），或 Debian 的 `resolvconf` 软件包。边缘节点选用本机递归时会关掉这条转发联动，并把系统解析（`/etc/resolv.conf`）指回机器原来的上游 DNS：

- 对 openresolv：注释掉 `/etc/resolvconf.conf` 里的 `unbound_conf=` 一行，并把它生成的 `/etc/unbound/unbound.conf.d/resolvconf_resolvers.conf` 移到备份目录。
- 对 Debian `resolvconf`：在 `/etc/default/unbound` 写入 `USE_RESOLVCONF_FORWARDS=false`。
- 两种都会在 `/etc/default/unbound` 写入 `RESOLVCONF=false`，再执行 `resolvconf -d lo.unbound`。只有系统还有其他上游记录时才这样做，否则保持不变。

原文件备份在 `/var/lib/edgelink-agent/dns-resolver-link/`，`state.json` 记录改了哪些文件。边缘节点本机日志里有一行 `dns: Unbound now does its own recursion: turned off the … forwarding link`。

**推荐做法：卸载前先在面板把这台机器改成「跟随系统 DNS」**，等配置应用成功。边缘节点会删除自己的 `zz-edgelink.conf`，按备份原样还原上面的文件，重新登记 `lo.unbound`，然后删除备份目录。之后再卸载。

卸载脚本发现备份目录还在时会提醒；加 `--purge` 时也会保留这个目录。如果边缘节点已经卸载，可以用 root 手动还原，分两步。

**第一步：还原。** 整段执行下面的命令手动还原。它只处理 `state.json` 里列出的文件：

- 原来存在的文件，按 `state.json` 记录的权限写回原件；
- 原来不存在、由边缘节点新建的文件（`existed` 为 `false`），删掉；
- 被移走的转发文件，如果 openresolv 已经重新生成，就保留新的；
- 没列出的文件不动。例如边缘节点没改过的管理员自己的 `/etc/default/unbound`。

它会先检查，任何一项不满足都不改任何文件就停下：`state.json` 存在、不为空、内容完整；需要的备份副本都在。还原过程中任何一步失败也会立即停下。这两种情况都会打印「还原中止」，并且**不会删除备份目录**。这段命令在单独的 bash 里运行，停下时不会关掉你当前的终端。可以重复执行。

```bash
bash <<'EOF'
set -u
B=/var/lib/edgelink-agent/dns-resolver-link
S=$B/state.json
fail() {
  echo "还原中止：$*" >&2
  echo "备份目录 $B 没有删除，原件还在 $B/files/。不要删除这个目录；把上面的输出和 $S 的内容交给维护者处理。" >&2
  exit 1
}
[ -s "$S" ] || fail "$S 不存在或是空文件"
# state.json 由边缘节点按固定格式写出：首行 {、末行 }、version 为 1、每个文件条目完整
LIST=$(awk -F'"' '
  NR == 1 && $0 != "{" { bad = 1 }
  /^}$/ { closed = NR }
  $2 == "version" && $3 ~ /^: 1,?$/ { ver = 1 }
  $2 == "path" { p = $4; n++ }
  $2 == "kind" { k = $4 }
  $2 == "backup" { b = $4 }
  $2 == "existed" { e = ($3 ~ /true/) ? "true" : (($3 ~ /false/) ? "false" : "") }
  $2 == "mode" { m = $3; gsub(/[^0-9]/, "", m) }
  /^    }/ {
    if (p == "" || (k != "edit" && k != "move") || e == "" || (e == "true" && b == "")) bad = 1
    print p, k, e, (m == "" ? 420 : m), (b == "" ? "-" : b); done++; p = k = e = m = b = ""
  }
  END { if (bad || !ver || closed != NR || n != done) exit 1 }
' "$S") || fail "$S 内容不完整或无法解析"
cat "$S"
# 先确认需要的备份副本都在，缺一个就什么都不改
while read -r path kind existed mode backup; do
  [ -n "$path" ] || continue
  [ "$existed" = true ] || continue
  [ "$kind" = move ] && [ -e "$path" ] && continue
  [ -r "$B/files/$backup" ] || fail "备份副本 $B/files/$backup 不存在，无法还原 $path"
done <<< "$LIST"
# 还原文件
while read -r path kind existed mode backup; do
  [ -n "$path" ] || continue
  case "$kind:$existed" in
    edit:true) install -m "$(printf %o "$mode")" "$B/files/$backup" "$path" || fail "写回 $path 失败" ;;
    move:true) [ -e "$path" ] || install -m "$(printf %o "$mode")" "$B/files/$backup" "$path" || fail "写回 $path 失败" ;;
    edit:false) rm -f "$path" || fail "删除 $path 失败" ;;
  esac
done <<< "$LIST"
# 边缘节点自己的 Unbound 配置，卸载脚本不会删
rm -f /etc/unbound/unbound.conf.d/zz-edgelink.conf || fail "删除 zz-edgelink.conf 失败"
systemctl reload unbound || fail "Unbound 重载失败（文件已写回）：查看 journalctl -u unbound"
# 重新登记：deregistered 为 true 时把 127.0.0.1 登记回系统解析；否则 Debian resolvconf 机器重跑一次钩子
if grep -q '"deregistered": true' "$S"; then
  /usr/libexec/unbound-helper resolvconf_start || fail "unbound-helper resolvconf_start 失败（文件已写回）"
elif grep -q '"debian_resolvconf"' "$S"; then
  resolvconf -u || fail "resolvconf -u 失败（文件已写回）"
fi
echo "还原完成。确认系统解析正常后，再做第二步删除备份目录。"
EOF
```

**第二步：删除备份目录。** 只有第一步最后打印了「还原完成」，并且你确认系统已经还原后才执行。可以看 `cat /etc/resolv.conf` 和 `unbound-control list_forwards` 是否和接管前一样，`getent hosts debian.org` 能否解析。

```bash
rm -rf /var/lib/edgelink-agent/dns-resolver-link
```

第一步打印「还原中止」时不要执行第二步。按提示保留备份目录：

- 如果是 `state.json` 或备份副本的问题，不要自己补写；
- 如果是文件已写回之后的重载或登记失败，修好 Unbound 后可以再执行一次第一步。

- 不要用 `cp -a` 直接拷备份：备份副本的权限是 0600，Unbound 重载时以 `unbound` 用户读配置，0600 的转发文件会读不到。
- 接管后如果又手动改过 `/etc/resolvconf.conf` 或 `/etc/default/unbound`，上面的命令会用原件覆盖这些改动，先和 `$B/files/` 里的原件对比一下。在面板切回「跟随系统 DNS」时，边缘节点会保留这些后来的改动，只撤销自己加的行。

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
