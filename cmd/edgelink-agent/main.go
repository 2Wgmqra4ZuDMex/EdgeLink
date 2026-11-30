package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"edgelink/internal/agent/client"
	"edgelink/internal/agent/coredriver"
	"edgelink/internal/agent/dnsmgr"
	"edgelink/internal/agent/firewall"
	"edgelink/internal/agent/nginx"
)

var version = "0.1.0"

func main() {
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
		unboundBinFlag         string
		unboundConfFlag        string
		unboundManagedConfFlag string
		unboundAutoInstallFlag bool
	)

	defaultAutoInstall := parseBoolEnvDefault("NGINX_AUTO_INSTALL", true)
	defaultUnboundAutoInstall := parseBoolEnvDefault("UNBOUND_AUTO_INSTALL", true)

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
	flag.StringVar(&unboundBinFlag, "unbound-bin", "", "Path to unbound executable (env: UNBOUND_BIN, default: unbound)")
	flag.StringVar(&unboundConfFlag, "unbound-conf", "", "Path to host unbound.conf (env: UNBOUND_CONF, default: /etc/unbound/unbound.conf)")
	flag.StringVar(&unboundManagedConfFlag, "unbound-managed-conf", "", "Path to EdgeLink-managed Unbound config file (env: UNBOUND_MANAGED_CONF, default: /etc/unbound/unbound.conf.d/zz-edgelink.conf)")
	flag.BoolVar(&unboundAutoInstallFlag, "unbound-auto-install", defaultUnboundAutoInstall, "Automatically install unbound on Linux when unbound_local DNS mode is pushed (env: UNBOUND_AUTO_INSTALL)")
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
	unboundBin := firstNonEmpty(unboundBinFlag, os.Getenv("UNBOUND_BIN"), "unbound")
	unboundConf := firstNonEmpty(unboundConfFlag, os.Getenv("UNBOUND_CONF"), "/etc/unbound/unbound.conf")
	unboundManagedConf := firstNonEmpty(unboundManagedConfFlag, os.Getenv("UNBOUND_MANAGED_CONF"), "/etc/unbound/unbound.conf.d/zz-edgelink.conf")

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
	})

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
		DNS:               dnsMgr,
	}, driver)
	if err != nil {
		fmt.Fprintf(os.Stderr, "edgelink-agent: init client: %v\n", err)
		os.Exit(1)
	}

	ctx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	log.Printf("edgelink-agent starting (server=%s state=%s singbox=%s)", serverURL, stateFile, singboxBin)
	if err := agClient.Run(ctx); err != nil {
		log.Printf("edgelink-agent exited with error: %v", err)
	}

	_ = agClient.Close()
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
