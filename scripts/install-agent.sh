#!/usr/bin/env sh
set -eu

BIN_DEST="/usr/local/bin/edgelink-agent"
ENV_DIR="/etc/edgelink-agent"
ENV_FILE="/etc/edgelink-agent/agent.env"
CERT_DIR="/etc/panel/certs"
SERVICE_DEST="/etc/systemd/system/edgelink-agent.service"

SERVER_URL="${SERVER_URL:-}"
MACHINE_TOKEN="${MACHINE_TOKEN:-}"
STATE_DIR="${STATE_DIR:-/var/lib/edgelink-agent}"
SINGBOX_BIN="${SINGBOX_BIN:-}"
BIN_URL="${BIN_URL:-}"
LOCAL_BIN="${LOCAL_BIN:-}"
GITHUB_REPO="${GITHUB_REPO:-}"
RELEASE_VERSION="${RELEASE_VERSION:-latest}"
GITHUB_TOKEN="${GITHUB_TOKEN:-}"
INSTALL_SINGBOX=0
SINGBOX_URL="${SINGBOX_URL:-}"
SERVICE_FILE="${SERVICE_FILE:-}"
UNINSTALL=0
PURGE=0
ARCH=""

log_info() {
    printf '[edgelink-install] %s\n' "$*"
}

log_warn() {
    printf '[edgelink-install] WARNING: %s\n' "$*" >&2
}

log_err() {
    printf '[edgelink-install] ERROR: %s\n' "$*" >&2
}

usage() {
    cat <<'EOF'
Usage: install-agent.sh [OPTIONS]

Install or uninstall the EdgeLink edge node agent (systemd).

Options:
  --server <url>          Center node URL (e.g. https://panel.example.com)
  --token <token>         Edge node machine token
  --state-dir <dir>       Agent state directory (default: /var/lib/edgelink-agent)
  --singbox-bin <path>    Path to sing-box binary (default: auto-detect or /usr/local/bin/sing-box)
  --bin-url <url>         Download URL for edgelink-agent Linux binary
  --local-bin <path>      Local path to edgelink-agent binary to install
  --github-repo <o/r>     GitHub repository (owner/repo) to download release assets from
  --version <tag>         Release tag for --github-repo (default: latest)
  --github-token <token>  GitHub token for private repository releases (env: GITHUB_TOKEN)
  --install-singbox       Install sing-box from --singbox-url or --github-repo if missing
  --singbox-url <url>     Custom download URL for sing-box binary (used with --install-singbox)
  --service-file <path>   Custom systemd unit file to install instead of built-in template
  --uninstall             Uninstall binary and systemd service (preserves state unless --purge)
  --purge                 Used with --uninstall to also remove state and env directories
  -h, --help              Show this help message
EOF
}

require_arg() {
    if [ "$#" -lt 2 ] || [ -z "$2" ]; then
        log_err "Option $1 requires a non-empty argument."
        exit 2
    fi
}

parse_args() {
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --server)
                require_arg "$@"
                SERVER_URL="$2"
                shift 2
                ;;
            --token)
                require_arg "$@"
                MACHINE_TOKEN="$2"
                shift 2
                ;;
            --state-dir)
                require_arg "$@"
                STATE_DIR="$2"
                shift 2
                ;;
            --singbox-bin)
                require_arg "$@"
                SINGBOX_BIN="$2"
                shift 2
                ;;
            --bin-url)
                require_arg "$@"
                BIN_URL="$2"
                shift 2
                ;;
            --local-bin)
                require_arg "$@"
                LOCAL_BIN="$2"
                shift 2
                ;;
            --github-repo)
                require_arg "$@"
                GITHUB_REPO="$2"
                shift 2
                ;;
            --version)
                require_arg "$@"
                RELEASE_VERSION="$2"
                shift 2
                ;;
            --github-token)
                require_arg "$@"
                GITHUB_TOKEN="$2"
                shift 2
                ;;
            --install-singbox)
                INSTALL_SINGBOX=1
                shift
                ;;
            --singbox-url)
                require_arg "$@"
                SINGBOX_URL="$2"
                shift 2
                ;;
            --service-file)
                require_arg "$@"
                SERVICE_FILE="$2"
                shift 2
                ;;
            --uninstall)
                UNINSTALL=1
                shift
                ;;
            --purge)
                PURGE=1
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                log_err "Unknown option: $1"
                usage >&2
                exit 2
                ;;
        esac
    done
}

check_root_and_os() {
    if [ "$(id -u)" -ne 0 ]; then
        log_err "This script must be run as root."
        exit 1
    fi

    os_name="$(uname -s)"
    if [ "$os_name" != "Linux" ]; then
        log_err "Unsupported OS: $os_name (Linux required)."
        exit 1
    fi

    if ! command -v systemctl >/dev/null 2>&1; then
        log_err "systemctl is required for bare-metal systemd installation."
        exit 1
    fi
}

detect_arch() {
    raw_arch="$(uname -m)"
    case "$raw_arch" in
        x86_64|amd64)
            ARCH="amd64"
            ;;
        aarch64|arm64)
            ARCH="arm64"
            ;;
        *)
            log_err "Unsupported architecture: $raw_arch (supported: amd64, arm64)."
            exit 1
            ;;
    esac
    log_info "Detected architecture: $ARCH"
}

release_base_url() {
    if [ -z "$GITHUB_REPO" ]; then
        return 0
    fi
    repo_trimmed="${GITHUB_REPO#/}"
    repo_trimmed="${repo_trimmed%/}"
    if [ -z "$RELEASE_VERSION" ] || [ "$RELEASE_VERSION" = "latest" ]; then
        printf 'https://github.com/%s/releases/latest/download\n' "$repo_trimmed"
    else
        printf 'https://github.com/%s/releases/download/%s\n' "$repo_trimmed" "$RELEASE_VERSION"
    fi
}

download_file() {
    url="$1"
    dest="$2"
    if command -v curl >/dev/null 2>&1; then
        if [ -n "$GITHUB_TOKEN" ]; then
            curl -fsSL -H "Authorization: Bearer ${GITHUB_TOKEN}" --retry 5 --retry-delay 3 --retry-max-time 60 -o "$dest" "$url"
        else
            curl -fsSL --retry 5 --retry-delay 3 --retry-max-time 60 -o "$dest" "$url"
        fi
        return 0
    fi
    if command -v wget >/dev/null 2>&1; then
        if [ -n "$GITHUB_TOKEN" ]; then
            wget -q --header="Authorization: Bearer ${GITHUB_TOKEN}" --tries=5 --waitretry=3 -O "$dest" "$url"
        else
            wget -q --tries=5 --waitretry=3 -O "$dest" "$url"
        fi
        return 0
    fi
    log_err "Neither curl nor wget is available to download $url."
    return 1
}

install_binary() {
    tmp_bin="$(mktemp /tmp/edgelink-agent.XXXXXX)"
    trap 'rm -f "$tmp_bin"' EXIT INT TERM

    if [ -n "$LOCAL_BIN" ]; then
        if [ ! -f "$LOCAL_BIN" ]; then
            log_err "Local binary not found: $LOCAL_BIN"
            exit 1
        fi
        log_info "Installing edgelink-agent from local file: $LOCAL_BIN"
        cp "$LOCAL_BIN" "$tmp_bin"
    else
        if [ -z "$BIN_URL" ]; then
            if [ -n "$GITHUB_REPO" ]; then
                BIN_URL="$(release_base_url)/edgelink-agent-linux-${ARCH}"
            else
                base_url="${SERVER_URL%/}"
                BIN_URL="${base_url}/downloads/edgelink-agent-linux-${ARCH}"
            fi
        fi
        log_info "Downloading edgelink-agent ($ARCH) from: $BIN_URL"
        if ! download_file "$BIN_URL" "$tmp_bin"; then
            log_err "Failed to download edgelink-agent from $BIN_URL (you may pass --local-bin, --bin-url, or --github-repo)."
            exit 1
        fi
    fi

    if [ ! -s "$tmp_bin" ]; then
        log_err "Installed binary is empty."
        exit 1
    fi

    chmod 0755 "$tmp_bin"
    mv -f "$tmp_bin" "$BIN_DEST"
    trap - EXIT INT TERM
    log_info "Installed binary at $BIN_DEST"
}

prepare_dirs_and_certs() {
    mkdir -p "$STATE_DIR" "$ENV_DIR" "$CERT_DIR"
    chmod 0700 "$STATE_DIR" "$ENV_DIR"
    chmod 0755 "$CERT_DIR"

    if [ ! -s "$CERT_DIR/default.crt" ] || [ ! -s "$CERT_DIR/default.key" ]; then
        if command -v openssl >/dev/null 2>&1; then
            log_info "Generating fallback self-signed ECDSA P-256 certificate in $CERT_DIR"
            openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
                -nodes -days 3650 -subj "/CN=edgelink.local" \
                -keyout "$CERT_DIR/default.key" -out "$CERT_DIR/default.crt" >/dev/null 2>&1
            chmod 0600 "$CERT_DIR/default.key"
            chmod 0644 "$CERT_DIR/default.crt"
        else
            log_warn "openssl not found; skipping fallback self-signed certificate generation in $CERT_DIR"
        fi
    fi
}

resolve_singbox_bin() {
    if [ -z "$SINGBOX_BIN" ]; then
        if detected_sb="$(command -v sing-box 2>/dev/null || true)" && [ -n "$detected_sb" ]; then
            SINGBOX_BIN="$detected_sb"
        else
            SINGBOX_BIN="/usr/local/bin/sing-box"
        fi
    fi

    if [ ! -x "$SINGBOX_BIN" ] && [ "$INSTALL_SINGBOX" -eq 1 ]; then
        sb_url="$SINGBOX_URL"
        if [ -z "$sb_url" ] && [ -n "$GITHUB_REPO" ]; then
            sb_url="$(release_base_url)/sing-box-linux-${ARCH}"
        fi
        if [ -z "$sb_url" ]; then
            log_err "--install-singbox requires --github-repo or --singbox-url when sing-box is not already installed at $SINGBOX_BIN."
            exit 2
        fi

        mkdir -p "$(dirname "$SINGBOX_BIN")"
        tmp_sb="$(mktemp /tmp/sing-box.XXXXXX)"
        trap 'rm -f "$tmp_sb"' EXIT INT TERM

        log_info "Downloading sing-box ($ARCH) from: $sb_url"
        if ! download_file "$sb_url" "$tmp_sb"; then
            log_err "Failed to download sing-box from $sb_url"
            exit 1
        fi
        if [ ! -s "$tmp_sb" ]; then
            log_err "Downloaded sing-box binary is empty."
            exit 1
        fi
        chmod 0755 "$tmp_sb"
        mv -f "$tmp_sb" "$SINGBOX_BIN"
        trap - EXIT INT TERM
    fi

    if [ ! -x "$SINGBOX_BIN" ]; then
        log_warn "sing-box binary not found or not executable at $SINGBOX_BIN; install sing-box (or pass --install-singbox) before expecting proxy traffic."
    else
        log_info "Using sing-box binary: $SINGBOX_BIN"
        if sb_ver="$("$SINGBOX_BIN" version 2>/dev/null | head -n 1)" && [ -n "$sb_ver" ]; then
            log_info "sing-box version: $sb_ver"
        fi
    fi
}

validate_env_value() {
    key="$1"
    val="$2"
    nl_char="$(printf '\n_')"
    nl_char="${nl_char%_}"
    cr_char="$(printf '\r')"
    case "$val" in
        *"$nl_char"*|*"$cr_char"*)
            log_err "$key must not contain newline or carriage-return characters."
            exit 2
            ;;
    esac
    cleaned="$(printf '%s' "$val" | LC_ALL=C tr -d '\001-\037\177')"
    if [ "$cleaned" != "$val" ]; then
        log_err "$key contains unsafe control characters."
        exit 2
    fi
}

format_env_line() {
    key="$1"
    val="$2"
    validate_env_value "$key" "$val"
    # Format for systemd EnvironmentFile= (double-quoted C-style backslash/quote escaping).
    escaped="$(printf '%s' "$val" | sed 's/\\/\\\\/g; s/"/\\"/g')"
    printf '%s="%s"\n' "$key" "$escaped"
}

write_env_file() {
    validate_env_value "SERVER_URL" "$SERVER_URL"
    validate_env_value "MACHINE_TOKEN" "$MACHINE_TOKEN"
    validate_env_value "STATE_DIR" "$STATE_DIR"
    validate_env_value "SINGBOX_BIN" "$SINGBOX_BIN"
    validate_env_value "GITHUB_REPO" "$GITHUB_REPO"
    validate_env_value "RELEASE_VERSION" "$RELEASE_VERSION"
    validate_env_value "GITHUB_TOKEN" "$GITHUB_TOKEN"
    validate_env_value "SINGBOX_URL" "$SINGBOX_URL"

    (
        umask 077
        {
            format_env_line "SERVER_URL" "$SERVER_URL"
            format_env_line "MACHINE_TOKEN" "$MACHINE_TOKEN"
            format_env_line "STATE_DIR" "$STATE_DIR"
            format_env_line "SINGBOX_BIN" "$SINGBOX_BIN"
        } > "$ENV_FILE"
    )
    chmod 0600 "$ENV_FILE"
    log_info "Wrote environment configuration to $ENV_FILE (mode 0600)"
}

install_service_unit() {
    if [ -n "$SERVICE_FILE" ]; then
        if [ ! -f "$SERVICE_FILE" ]; then
            log_err "Service file not found: $SERVICE_FILE"
            exit 1
        fi
        cp "$SERVICE_FILE" "$SERVICE_DEST"
    else
        cat > "$SERVICE_DEST" <<EOF
[Unit]
Description=EdgeLink Edge Node Agent Service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
EnvironmentFile=${ENV_FILE}
WorkingDirectory=${STATE_DIR}
ExecStart=${BIN_DEST}
Restart=always
RestartSec=5s
LimitNOFILE=1048576
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF
    fi
    chmod 0644 "$SERVICE_DEST"
    log_info "Installed systemd unit at $SERVICE_DEST"
}

start_and_verify_service() {
    systemctl daemon-reload
    systemctl enable edgelink-agent
    systemctl restart edgelink-agent

    if systemctl is-active --quiet edgelink-agent; then
        log_info "edgelink-agent service is active and running."
    else
        log_err "edgelink-agent service failed to become active. Check: journalctl -u edgelink-agent -n 50 --no-pager"
        exit 1
    fi
}

do_uninstall() {
    log_info "Uninstalling edgelink-agent..."
    if systemctl list-unit-files 2>/dev/null | grep -q '^edgelink-agent\.service'; then
        systemctl stop edgelink-agent 2>/dev/null || true
        systemctl disable edgelink-agent 2>/dev/null || true
    fi
    rm -f "$SERVICE_DEST" "$BIN_DEST"
    systemctl daemon-reload 2>/dev/null || true

    # Local recursion may have turned off openresolv / Debian resolvconf
    # forwarding for Unbound; its backup is the only way back.
    dns_link_dir="$STATE_DIR/dns-resolver-link"
    if [ -f "$dns_link_dir/state.json" ]; then
        log_warn "EdgeLink turned off the system resolver's forwarding link for Unbound; the originals are in $dns_link_dir."
        log_warn "Restore them as described in deploy/prod/README.md (section 3, 卸载前先还原 DNS). They are kept even with --purge."
    fi

    if [ "$PURGE" -eq 1 ]; then
        if [ -f "$dns_link_dir/state.json" ]; then
            find "$STATE_DIR" -mindepth 1 -maxdepth 1 ! -name dns-resolver-link -exec rm -rf {} +
            rm -rf "$ENV_DIR"
            log_info "Purged $STATE_DIR (except $dns_link_dir) and $ENV_DIR."
        else
            rm -rf "$STATE_DIR" "$ENV_DIR"
            log_info "Purged $STATE_DIR and $ENV_DIR."
        fi
    else
        log_info "Preserved state and config directories ($STATE_DIR, $ENV_DIR). Pass --purge to delete them."
    fi
    log_info "Uninstallation complete."
}

main() {
    parse_args "$@"
    check_root_and_os

    if [ "$UNINSTALL" -eq 1 ]; then
        do_uninstall
        exit 0
    fi

    if [ -z "$SERVER_URL" ]; then
        log_err "--server is required for installation."
        exit 2
    fi
    if [ -z "$MACHINE_TOKEN" ]; then
        log_err "--token is required for installation."
        exit 2
    fi

    validate_env_value "SERVER_URL" "$SERVER_URL"
    validate_env_value "MACHINE_TOKEN" "$MACHINE_TOKEN"
    validate_env_value "STATE_DIR" "$STATE_DIR"
    validate_env_value "SINGBOX_BIN" "$SINGBOX_BIN"
    validate_env_value "GITHUB_REPO" "$GITHUB_REPO"
    validate_env_value "RELEASE_VERSION" "$RELEASE_VERSION"
    validate_env_value "GITHUB_TOKEN" "$GITHUB_TOKEN"
    validate_env_value "SINGBOX_URL" "$SINGBOX_URL"

    detect_arch
    install_binary
    prepare_dirs_and_certs
    resolve_singbox_bin
    write_env_file
    install_service_unit
    start_and_verify_service
}

main "$@"
