package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"edgelink/internal/pkg/crypto"
	"edgelink/internal/server/alert"
	"edgelink/internal/server/api"
	"edgelink/internal/server/cert"
	"edgelink/internal/server/cluster"
	"edgelink/internal/server/compiler"
	"edgelink/internal/server/entitlement"
	"edgelink/internal/server/lifecycle"
	"edgelink/internal/server/store/sqlite"
	"edgelink/web"
)

var version = "dev"

func main() {
	logger := log.New(os.Stdout, "[edgelink-server] ", log.LstdFlags)

	defaultListen := firstEnv("LISTEN_ADDR", "ADDR", "EDGELINK_LISTEN_ADDR")
	if defaultListen == "" {
		defaultListen = ":8080"
	}
	defaultDB := firstEnv("DB_PATH", "EDGELINK_DB_PATH")
	if defaultDB == "" {
		defaultDB = "./data/edgelink.db"
	}
	defaultAdminPath := firstEnv("ADMIN_PATH", "EDGELINK_ADMIN_PATH")
	if defaultAdminPath == "" {
		defaultAdminPath = "/admin"
	}
	defaultSecret := firstEnv("MASTER_SECRET", "JWT_SECRET", "EDGELINK_MASTER_SECRET")
	defaultCookieSecure := parseBoolEnv("COOKIE_SECURE", "EDGELINK_COOKIE_SECURE")
	defaultSubProfileTitle := firstEnv("SUB_PROFILE_TITLE", "EDGELINK_SUB_PROFILE_TITLE")

	var (
		showVersion     bool
		listenAddr      string
		addrAlias       string
		dbPath          string
		dbAlias         string
		adminPath       string
		masterSecret    string
		cookieSecure    bool
		subProfileTitle string
	)

	flag.BoolVar(&showVersion, "version", false, "print version and exit")
	flag.StringVar(&listenAddr, "listen-addr", defaultListen, "HTTP/WS listen address")
	flag.StringVar(&addrAlias, "addr", "", "alias for -listen-addr")
	flag.StringVar(&dbPath, "db-path", defaultDB, "SQLite database file path")
	flag.StringVar(&dbAlias, "db", "", "alias for -db-path")
	flag.StringVar(&adminPath, "admin-path", defaultAdminPath, "stealth admin path prefix")
	flag.StringVar(&masterSecret, "master-secret", defaultSecret, "master secret for key derivation")
	flag.BoolVar(&cookieSecure, "cookie-secure", defaultCookieSecure, "mark admin session cookie as Secure (HTTPS)")
	flag.StringVar(&subProfileTitle, "sub-profile-title", defaultSubProfileTitle, "subscription profile title")
	flag.Parse()

	if showVersion {
		fmt.Printf("edgelink-server %s\n", version)
		return
	}

	if strings.TrimSpace(addrAlias) != "" {
		listenAddr = strings.TrimSpace(addrAlias)
	}
	if strings.TrimSpace(dbAlias) != "" {
		dbPath = strings.TrimSpace(dbAlias)
	}
	adminPath = api.NormalizeAdminPath(adminPath)

	if strings.TrimSpace(masterSecret) == "" {
		ephemeral, err := crypto.RandomToken(32)
		if err != nil {
			logger.Fatalf("failed to generate ephemeral master secret: %v", err)
		}
		masterSecret = ephemeral
		logger.Printf("WARNING: MASTER_SECRET not set; using ephemeral secret (sessions and encrypted keys will not survive restart)")
	}

	masterKey, err := crypto.DeriveKey(masterSecret)
	if err != nil {
		logger.Fatalf("derive master key: %v", err)
	}

	st, err := sqlite.Open(dbPath)
	if err != nil {
		logger.Fatalf("open sqlite store (%s): %v", dbPath, err)
	}

	hookBus := entitlement.NewHookBus(256)
	alertSvc := alert.NewService(st, masterKey, hookBus, alert.WithLogger(logger))
	comp := compiler.NewCompiler(compiler.WithDecryptKey(masterKey))
	certSvc := cert.NewService(st, masterKey, cert.WithLogger(logger), cert.WithHookBus(hookBus))
	hub := cluster.NewHub(
		st,
		comp,
		cluster.WithLogger(logger),
		cluster.WithMasterKey(masterKey),
		cluster.WithCertBundleProvider(certSvc.BuildMachineCerts),
		cluster.WithHookBus(hookBus),
	)
	certSvc.SetNotifier(hub.NotifyMachineStrict)

	webFS, err := web.DistFS()
	if err != nil {
		_ = hub.Close()
		hookBus.Close()
		_ = alertSvc.Close()
		_ = st.Close()
		logger.Fatalf("load embedded web fs: %v", err)
	}

	apiSrv, err := api.NewServer(st, hub, api.Config{
		AdminPath:    adminPath,
		MasterKey:    masterKey,
		WebFS:        webFS,
		CertService:  certSvc,
		AlertService: alertSvc,
		HookBus:      hookBus,
		ReleaseConfig: api.ReleaseConfig{
			Repo:              firstEnv("RELEASE_REPO", "EDGELINK_RELEASE_REPO"),
			ReleaseAPIBaseURL: firstEnv("RELEASE_API_BASE_URL", "EDGELINK_RELEASE_API_BASE_URL"),
		},
		CookieSecure:    cookieSecure,
		SubProfileTitle: subProfileTitle,
		Version:         version,
	})
	if err != nil {
		_ = hub.Close()
		hookBus.Close()
		_ = alertSvc.Close()
		_ = st.Close()
		logger.Fatalf("init api server: %v", err)
	}

	httpSrv := &http.Server{
		Addr:              listenAddr,
		Handler:           apiSrv,
		ReadHeaderTimeout: 10 * time.Second,
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go certSvc.StartRenewLoop(sigCtx, 12*time.Hour)
	lifecycleSvc := lifecycle.NewScheduler(st, hub, lifecycle.WithLogger(logger))
	go lifecycleSvc.Start(sigCtx, time.Minute)
	go lifecycle.RunNginxAutoBlacklist(sigCtx, st, hub, logger)

	errCh := make(chan error, 1)
	go func() {
		logger.Printf("listening on %s (admin_path=%s, db=%s)", listenAddr, apiSrv.AdminPath(), dbPath)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-sigCtx.Done():
		logger.Printf("shutdown signal received")
	case err := <-errCh:
		if err != nil {
			logger.Printf("server error: %v", err)
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(shutdownCtx); err != nil {
		logger.Printf("http shutdown error: %v", err)
	}
	if err := hub.Close(); err != nil {
		logger.Printf("hub close error: %v", err)
	}
	hookBus.Close()
	if err := alertSvc.Close(); err != nil {
		logger.Printf("alert service close error: %v", err)
	}
	if err := st.Close(); err != nil {
		logger.Printf("store close error: %v", err)
	}
	logger.Printf("shutdown complete")
}

func firstEnv(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

func parseBoolEnv(keys ...string) bool {
	switch strings.ToLower(firstEnv(keys...)) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}
