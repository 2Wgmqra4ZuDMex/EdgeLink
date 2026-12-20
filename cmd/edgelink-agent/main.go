package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gorilla/websocket"

	"edgelink/internal/agent/client"
	"edgelink/internal/agent/coredriver"
	"edgelink/internal/agent/dnsmgr"
	"edgelink/internal/agent/firewall"
	"edgelink/internal/agent/nettune"
	"edgelink/internal/agent/nginx"
	"edgelink/internal/agent/ops"
	"edgelink/internal/agent/tunnel"
	"edgelink/internal/agent/updater"
	"edgelink/internal/pkg/protocol"
)

var version = "0.1.0"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "ssh-proxy" {
		runSSHProxy(os.Args[2:])
		return
	}

	var (
		showVersion            bool
		serverURLFlag          string
		machineTokenFlag       string
		stateDirFlag           string
		statePathFlag          string
		singboxBinFlag         string
		statsAddrFlag          string
		heartbeatFlag          string
		trafficFlag            string
		nginxBinFlag           string
		nginxConfFlag          string
		nginxDirFlag           string
		nginxAutoInstallFlag   bool
		certDirFlag            string
		unboundBinFlag         string
		unboundConfFlag        string
		unboundManagedConfFlag string
		unboundAutoInstallFlag bool
		netTuneConfFlag        string
		netTuneModulesConfFlag string
		allowOpsSSHFlag        bool
		allowSelfUpdateFlag    bool
	)

	defaultAutoInstall := parseBoolEnvDefault("NGINX_AUTO_INSTALL", true)
	defaultUnboundAutoInstall := parseBoolEnvDefault("UNBOUND_AUTO_INSTALL", true)
	defaultAllowOpsSSH := parseBoolEnvDefault("ALLOW_OPS_SSH", false)
	defaultAllowSelfUpdate := parseBoolEnvDefault("ALLOW_SELF_UPDATE", true)

	flag.BoolVar(&showVersion, "version", false, "print version and exit")
	flag.StringVar(&serverURLFlag, "server-url", "", "Center server WebSocket or HTTP(S) URL (env: SERVER_URL, EDGELINK_SERVER)")
	flag.StringVar(&machineTokenFlag, "machine-token", "", "Edge machine authentication token (env: MACHINE_TOKEN, TOKEN)")
	flag.StringVar(&stateDirFlag, "state-dir", "", "Directory for state.json and sing-box.json (env: STATE_DIR)")
	flag.StringVar(&statePathFlag, "state-path", "", "Path to state.json or state directory (env: STATE_PATH)")
	flag.StringVar(&singboxBinFlag, "singbox-bin", "", "Path to sing-box executable (env: SINGBOX_BIN, default: sing-box)")
	flag.StringVar(&statsAddrFlag, "stats-addr", "", "Override sing-box v2ray_api listen address (env: STATS_ADDR)")
	flag.StringVar(&heartbeatFlag, "heartbeat-interval", "", "Heartbeat interval duration or seconds (env: HEARTBEAT_INTERVAL)")
	flag.StringVar(&trafficFlag, "traffic-interval", "", "Traffic report interval duration or seconds (env: TRAFFIC_INTERVAL)")
	flag.StringVar(&nginxBinFlag, "nginx-bin", "", "Path to nginx executable (env: NGINX_BIN, default: nginx)")
	flag.StringVar(&nginxConfFlag, "nginx-conf", "", "Path to host nginx.conf (env: NGINX_CONF, default: /etc/nginx/nginx.conf)")
	flag.StringVar(&nginxDirFlag, "nginx-dir", "", "Directory for EdgeLink-managed nginx configs (env: NGINX_DIR, default: /etc/edgelink/nginx)")
	flag.BoolVar(&nginxAutoInstallFlag, "nginx-auto-install", defaultAutoInstall, "Automatically install nginx and stream module on Linux when enabled configs are pushed (env: NGINX_AUTO_INSTALL)")
	flag.StringVar(&certDirFlag, "cert-dir", "", "Override directory for /etc/edgelink/certs certificate files (env: CERT_DIR)")
	flag.StringVar(&unboundBinFlag, "unbound-bin", "", "Path to unbound executable (env: UNBOUND_BIN, default: unbound)")
	flag.StringVar(&unboundConfFlag, "unbound-conf", "", "Path to host unbound.conf (env: UNBOUND_CONF, default: /etc/unbound/unbound.conf)")
	flag.StringVar(&unboundManagedConfFlag, "unbound-managed-conf", "", "Path to EdgeLink-managed Unbound config file (env: UNBOUND_MANAGED_CONF, default: /etc/unbound/unbound.conf.d/zz-edgelink.conf)")
	flag.BoolVar(&unboundAutoInstallFlag, "unbound-auto-install", defaultUnboundAutoInstall, "Automatically install unbound on Linux when unbound_local DNS mode is pushed (env: UNBOUND_AUTO_INSTALL)")
	flag.StringVar(&netTuneConfFlag, "nettune-conf", "", "Path to EdgeLink-managed sysctl drop-in file (env: NETTUNE_CONF, default: /etc/sysctl.d/99-edgelink-net-tune.conf)")
	flag.StringVar(&netTuneModulesConfFlag, "nettune-modules-conf", "", "Path to EdgeLink-managed BBR modules-load file (env: NETTUNE_MODULES_CONF, default: /etc/modules-load.d/edgelink-bbr.conf)")
	flag.BoolVar(&allowOpsSSHFlag, "allow-ops-ssh", defaultAllowOpsSSH, "Allow Center-initiated Web PTY and 127.0.0.1:22 reverse SSH ops sessions (env: ALLOW_OPS_SSH)")
	flag.BoolVar(&allowSelfUpdateFlag, "allow-self-update", defaultAllowSelfUpdate, "Allow Center-initiated fail-closed agent self-update (env: ALLOW_SELF_UPDATE)")
	flag.Parse()

	if showVersion {
		fmt.Printf("edgelink-agent %s\n", version)
		return
	}

	serverURL := firstNonEmpty(serverURLFlag, os.Getenv("SERVER_URL"), os.Getenv("EDGELINK_SERVER"))
	machineToken := firstNonEmpty(machineTokenFlag, os.Getenv("MACHINE_TOKEN"), os.Getenv("TOKEN"))
	singboxBin := firstNonEmpty(singboxBinFlag, os.Getenv("SINGBOX_BIN"), "sing-box")
	statsAddr := firstNonEmpty(statsAddrFlag, os.Getenv("STATS_ADDR"))
	hbRaw := firstNonEmpty(heartbeatFlag, os.Getenv("HEARTBEAT_INTERVAL"))
	trRaw := firstNonEmpty(trafficFlag, os.Getenv("TRAFFIC_INTERVAL"))
	nginxBin := firstNonEmpty(nginxBinFlag, os.Getenv("NGINX_BIN"), "nginx")
	nginxConf := firstNonEmpty(nginxConfFlag, os.Getenv("NGINX_CONF"), "/etc/nginx/nginx.conf")
	nginxDir := firstNonEmpty(nginxDirFlag, os.Getenv("NGINX_DIR"), "/etc/edgelink/nginx")
	certDir := firstNonEmpty(certDirFlag, os.Getenv("CERT_DIR"))
	unboundBin := firstNonEmpty(unboundBinFlag, os.Getenv("UNBOUND_BIN"), "unbound")
	unboundConf := firstNonEmpty(unboundConfFlag, os.Getenv("UNBOUND_CONF"), "/etc/unbound/unbound.conf")
	unboundManagedConf := firstNonEmpty(unboundManagedConfFlag, os.Getenv("UNBOUND_MANAGED_CONF"), "/etc/unbound/unbound.conf.d/zz-edgelink.conf")
	netTuneConf := firstNonEmpty(netTuneConfFlag, os.Getenv("NETTUNE_CONF"), "/etc/sysctl.d/99-edgelink-net-tune.conf")
	netTuneModulesConf := firstNonEmpty(netTuneModulesConfFlag, os.Getenv("NETTUNE_MODULES_CONF"), "/etc/modules-load.d/edgelink-bbr.conf")

	if serverURL == "" {
		fmt.Fprintln(os.Stderr, "edgelink-agent: -server-url (or SERVER_URL/EDGELINK_SERVER) is required")
		os.Exit(2)
	}
	if machineToken == "" {
		fmt.Fprintln(os.Stderr, "edgelink-agent: -machine-token (or MACHINE_TOKEN/TOKEN) is required")
		os.Exit(2)
	}

	hbInterval, err := coredriver.ParseDurationFlexible(hbRaw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "edgelink-agent: invalid heartbeat interval: %v\n", err)
		os.Exit(2)
	}
	trInterval, err := coredriver.ParseDurationFlexible(trRaw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "edgelink-agent: invalid traffic interval: %v\n", err)
		os.Exit(2)
	}

	stateDir, stateFile := resolveAgentState(statePathFlag, stateDirFlag)

	driver := coredriver.NewProcessDriver(coredriver.Config{
		BinaryPath: singboxBin,
		ConfigPath: filepath.Join(stateDir, "sing-box.json"),
		WorkDir:    stateDir,
		StatsAddr:  statsAddr,
	})

	nginxMgr := nginx.NewHostManager(nginx.Config{
		NginxBin:       nginxBin,
		MainConfigPath: nginxConf,
		ConfDDir:       filepath.Join(filepath.Dir(nginxConf), "conf.d"),
		ManagedDir:     nginxDir,
		AutoInstall:    &nginxAutoInstallFlag,
	})

	dnsMgr := dnsmgr.NewUnboundHostManager(dnsmgr.Config{
		UnboundBin:      unboundBin,
		MainConfigPath:  unboundConf,
		ManagedConfPath: unboundManagedConf,
		AutoInstall:     &unboundAutoInstallFlag,
		ResolverLink:    dnsmgr.ResolverLinkConfig{BackupDir: filepath.Join(stateDir, "dns-resolver-link")},
		Logf:            log.Printf,
	})

	netTuneMgr := nettune.NewHostManager(nettune.Config{
		ConfPath:        netTuneConf,
		ModulesConfPath: netTuneModulesConf,
		StateDir:        stateDir,
	})

	opsExec := ops.NewExecutor(ops.Config{
		ServerURL:    serverURL,
		MachineToken: machineToken,
		AllowOpsSSH:  allowOpsSSHFlag,
	})

	tunnelMgr := tunnel.NewCompositeManager(
		tunnel.NewWSSYamuxManager(tunnel.Config{CertDir: certDir}),
		tunnel.NewQUICMuxManager(tunnel.QUICConfig{CertDir: certDir}),
	)

	ctx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	var agUpdater updater.Updater
	if allowSelfUpdateFlag {
		agUpdater, err = updater.NewHostUpdater(updater.HostConfig{
			ServerURL: serverURL,
			OnRestart: func() {
				log.Printf("edgelink-agent: self-update applied, shutting down for restart")
				stopSignals()
			},
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "edgelink-agent: init updater: %v\n", err)
			os.Exit(1)
		}
	}

	agClient, err := client.NewClient(client.Config{
		ServerURL:         serverURL,
		MachineToken:      machineToken,
		StatePath:         stateFile,
		DataDir:           stateDir,
		AgentVersion:      "edgelink-agent/" + version,
		HeartbeatInterval: hbInterval,
		TrafficInterval:   trInterval,
		Firewall:          firewall.NewLinuxPortHopManager(),
		Nginx:             nginxMgr,
		CertDir:           certDir,
		DNS:               dnsMgr,
		NetTune:           netTuneMgr,
		Tunnel:            tunnelMgr,
		Ops:               opsExec,
		Updater:           agUpdater,
	}, driver)
	if err != nil {
		fmt.Fprintf(os.Stderr, "edgelink-agent: init client: %v\n", err)
		os.Exit(1)
	}
	opsExec.SetControlSender(func(payload protocol.OpsSessionClosePayload) error {
		if !agClient.SendOpsClose(payload) {
			return errors.New("control ws unavailable")
		}
		return nil
	})

	log.Printf("edgelink-agent starting (server=%s state=%s singbox=%s)", serverURL, stateFile, singboxBin)
	if err := agClient.Run(ctx); err != nil {
		log.Printf("edgelink-agent exited with error: %v", err)
	}

	_ = agClient.Close()
	_ = tunnelMgr.Close()
	stopCtx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	if err := driver.Stop(stopCtx); err != nil {
		log.Printf("edgelink-agent stop coredriver: %v", err)
	}
}

func resolveAgentState(statePathFlag, stateDirFlag string) (string, string) {
	if strings.TrimSpace(statePathFlag) != "" || strings.TrimSpace(stateDirFlag) != "" {
		return client.ResolveStatePaths(statePathFlag, stateDirFlag)
	}
	envPath := os.Getenv("STATE_PATH")
	envDir := os.Getenv("STATE_DIR")
	if strings.TrimSpace(envPath) != "" || strings.TrimSpace(envDir) != "" {
		return client.ResolveStatePaths(envPath, envDir)
	}
	if runtime.GOOS == "linux" {
		const linuxDefaultDir = "/var/lib/edgelink-agent"
		if info, err := os.Stat(linuxDefaultDir); err == nil && info.IsDir() {
			return client.ResolveStatePaths("", linuxDefaultDir)
		}
	}
	return client.ResolveStatePaths("", "")
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func parseBoolEnvDefault(key string, def bool) bool {
	v := strings.TrimSpace(strings.ToLower(os.Getenv(key)))
	switch v {
	case "":
		return def
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	default:
		return def
	}
}

func runSSHProxy(args []string) {
	if err := runSSHProxyWithIO(args, os.Stdin, os.Stdout, os.Stderr); err != nil {
		fmt.Fprintf(os.Stderr, "edgelink-agent ssh-proxy: %v\n", err)
		os.Exit(1)
	}
}

func runSSHProxyWithIO(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("ssh-proxy", flag.ExitOnError)
	fs.SetOutput(stderr)

	var (
		rawURL   string
		token    string
		insecure bool
	)
	fs.StringVar(&rawURL, "url", strings.TrimSpace(os.Getenv("EDGELINK_OPS_URL")), "Center /tcp-ws WebSocket or HTTP(S) URL")
	fs.StringVar(&token, "token", strings.TrimSpace(os.Getenv("EDGELINK_OPS_TOKEN")), "Single-session ops ticket token")
	fs.BoolVar(&insecure, "insecure", false, "Skip TLS certificate verification")
	if err := fs.Parse(args); err != nil {
		return err
	}

	wsURL, err := normalizeSSHProxyURL(rawURL)
	if err != nil {
		return err
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return errors.New("-token is required")
	}

	dialer := *websocket.DefaultDialer
	dialer.HandshakeTimeout = 10 * time.Second
	if insecure {
		dialer.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}

	headers := http.Header{}
	headers.Set("Authorization", "Bearer "+token)
	headers.Set("X-Ops-Ticket", token)

	conn, resp, err := dialer.Dial(wsURL, headers)
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	if err != nil {
		if resp != nil {
			return fmt.Errorf("dial %s (status %d): %w", wsURL, resp.StatusCode, err)
		}
		return fmt.Errorf("dial %s: %w", wsURL, err)
	}
	defer conn.Close()

	return bridgeStdioWS(conn, stdin, stdout)
}

func normalizeSSHProxyURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("-url is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("parse -url: %w", err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		u.Scheme = "ws"
	case "https":
		u.Scheme = "wss"
	case "ws", "wss":
	default:
		return "", fmt.Errorf("unsupported url scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return "", errors.New("-url missing host")
	}
	return u.String(), nil
}

func bridgeStdioWS(conn *websocket.Conn, stdin io.Reader, stdout io.Writer) error {
	var writeMu sync.Mutex
	wsErrCh := make(chan error, 1)
	stdinEOFCh := make(chan struct{}, 1)

	go func() {
		for {
			msgType, data, err := conn.ReadMessage()
			if err != nil {
				wsErrCh <- err
				return
			}
			if msgType != websocket.BinaryMessage && msgType != websocket.TextMessage {
				continue
			}
			if len(data) == 0 {
				continue
			}
			for len(data) > 0 {
				n, werr := stdout.Write(data)
				if werr != nil {
					wsErrCh <- werr
					return
				}
				if n <= 0 {
					wsErrCh <- io.ErrShortWrite
					return
				}
				data = data[n:]
			}
		}
	}()

	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, err := stdin.Read(buf)
			if n > 0 {
				writeMu.Lock()
				_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
				werr := conn.WriteMessage(websocket.BinaryMessage, buf[:n])
				_ = conn.SetWriteDeadline(time.Time{})
				writeMu.Unlock()
				if werr != nil {
					return
				}
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					writeMu.Lock()
					_ = conn.WriteControl(
						websocket.CloseMessage,
						websocket.FormatCloseMessage(websocket.CloseNormalClosure, "eof"),
						time.Now().Add(time.Second),
					)
					writeMu.Unlock()
					select {
					case stdinEOFCh <- struct{}{}:
					default:
					}
				}
				return
			}
		}
	}()

	var err error
	select {
	case err = <-wsErrCh:
	case <-stdinEOFCh:
		timer := time.NewTimer(2 * time.Second)
		defer timer.Stop()
		select {
		case err = <-wsErrCh:
		case <-timer.C:
			return nil
		}
	}

	if err == nil || websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway) {
		return nil
	}
	return err
}
