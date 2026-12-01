package alert_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/pkg/protocol"
	"edgelink/internal/server/alert"
	"edgelink/internal/server/cluster"
	"edgelink/internal/server/compiler"
	"edgelink/internal/server/entitlement"
	"edgelink/internal/server/store/sqlite"
)

func openAlertTestStore(t *testing.T) *sqlite.Store {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "alert_test.db")
	st, err := sqlite.Open(dbPath)
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func startMockSMTPServer(t *testing.T) (host string, port int, received func() []string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen smtp: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var (
		mu   sync.Mutex
		msgs []string
	)

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				rw := bufio.NewReadWriter(bufio.NewReader(c), bufio.NewWriter(c))
				writeLine := func(s string) {
					_, _ = rw.WriteString(s + "\r\n")
					_ = rw.Flush()
				}
				writeLine("220 mock-smtp.local ESMTP ready")
				inData := false
				var dataBuf strings.Builder
				for {
					line, err := rw.ReadString('\n')
					if err != nil {
						return
					}
					trimmed := strings.TrimRight(line, "\r\n")
					if inData {
						if trimmed == "." {
							inData = false
							mu.Lock()
							msgs = append(msgs, dataBuf.String())
							mu.Unlock()
							dataBuf.Reset()
							writeLine("250 2.0.0 OK queued")
							continue
						}
						dataBuf.WriteString(line)
						continue
					}
					upper := strings.ToUpper(trimmed)
					switch {
					case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
						writeLine("250-mock-smtp.local")
						writeLine("250 AUTH PLAIN")
					case strings.HasPrefix(upper, "AUTH "):
						writeLine("235 2.7.0 Authentication successful")
					case strings.HasPrefix(upper, "MAIL FROM:"):
						writeLine("250 2.1.0 OK")
					case strings.HasPrefix(upper, "RCPT TO:"):
						writeLine("250 2.1.5 OK")
					case upper == "DATA":
						inData = true
						writeLine("354 Start mail input; end with <CRLF>.<CRLF>")
					case upper == "QUIT":
						writeLine("221 2.0.0 Bye")
						return
					default:
						writeLine("250 OK")
					}
				}
			}(conn)
		}
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	return tcpAddr.IP.String(), tcpAddr.Port, func() []string {
		mu.Lock()
		defer mu.Unlock()
		cp := make([]string, len(msgs))
		copy(cp, msgs)
		return cp
	}
}

func TestAlertService_OfflineGracePeriodCooldownAndSenders(t *testing.T) {
	ctx := context.Background()
	st := openAlertTestStore(t)

	masterKey, err := crypto.DeriveKey("alert-service-test-secret")
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}

	// 1. Mock Telegram receiver.
	var (
		tgMu   sync.Mutex
		tgReqs []map[string]any
		tgFail bool
	)
	const tgToken = "123456:SECRET_TELEGRAM_TOKEN"
	tgSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/bot"+tgToken+"/sendMessage" {
			http.Error(w, "wrong path", http.StatusNotFound)
			return
		}
		tgMu.Lock()
		fail := tgFail
		tgMu.Unlock()
		if fail {
			http.Error(w, `{"ok":false,"description":"upstream error for `+tgToken+`"}`, http.StatusBadGateway)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		tgMu.Lock()
		tgReqs = append(tgReqs, body)
		tgMu.Unlock()
		_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":42}}`))
	}))
	defer tgSrv.Close()

	// 2. Mock Webhook receiver verifying HMAC signature and custom headers.
	const hmacSecret = "whsec_super_secret_hmac"
	const bearerToken = "wh_bearer_secret"
	var (
		whMu   sync.Mutex
		whHits []alert.AlertPayload
		whSigs []string
	)
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if r.Header.Get("Authorization") != "Bearer "+bearerToken {
			http.Error(w, "missing bearer", http.StatusUnauthorized)
			return
		}
		if r.Header.Get("X-Custom-Env") != "prod-test" {
			http.Error(w, "missing custom header", http.StatusBadRequest)
			return
		}
		gotSig := r.Header.Get("X-EdgeLink-Signature")
		wantSig := "sha256=" + crypto.ComputeHMACSHA256Hex(hmacSecret, string(raw))
		if gotSig != wantSig {
			http.Error(w, "bad signature", http.StatusForbidden)
			return
		}
		var p alert.AlertPayload
		_ = json.Unmarshal(raw, &p)
		whMu.Lock()
		whHits = append(whHits, p)
		whSigs = append(whSigs, gotSig)
		whMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	// 3. Mock local TCP SMTP server.
	smtpHost, smtpPort, getSMTPMsgs := startMockSMTPServer(t)

	bus := entitlement.NewHookBus(64)
	svc := alert.NewService(st, masterKey, bus)
	t.Cleanup(func() {
		bus.Close()
		_ = svc.Close()
	})

	// Create all 3 channels and verify secret redaction.
	strPtr := func(s string) *string { return &s }
	typePtr := func(tp domain.AlertChannelType) *domain.AlertChannelType { return &tp }

	tgView, err := svc.CreateChannel(ctx, alert.ChannelInput{
		Name: strPtr("Ops Telegram"),
		Type: typePtr(domain.AlertChannelTelegram),
		Config: map[string]any{
			"bot_token":    tgToken,
			"chat_id":      "-100123456",
			"api_base_url": tgSrv.URL,
		},
	})
	if err != nil {
		t.Fatalf("CreateChannel(telegram): %v", err)
	}
	whView, err := svc.CreateChannel(ctx, alert.ChannelInput{
		Name: strPtr("Ops Webhook"),
		Type: typePtr(domain.AlertChannelWebhook),
		Config: map[string]any{
			"url":          whSrv.URL + "/hook",
			"hmac_secret":  hmacSecret,
			"bearer_token": bearerToken,
			"headers":      map[string]any{"X-Custom-Env": "prod-test"},
			"timeout_sec":  5,
		},
	})
	if err != nil {
		t.Fatalf("CreateChannel(webhook): %v", err)
	}
	smtpView, err := svc.CreateChannel(ctx, alert.ChannelInput{
		Name: strPtr("Ops SMTP"),
		Type: typePtr(domain.AlertChannelSMTP),
		Config: map[string]any{
			"host":     smtpHost,
			"port":     smtpPort,
			"username": "alertbot",
			"password": "smtp_secret_password",
			"from":     "noreply@edgelink.test",
			"to":       []string{"ops@edgelink.test"},
			"tls_mode": "none",
		},
	})
	if err != nil {
		t.Fatalf("CreateChannel(smtp): %v", err)
	}

	// Ensure views never contain plaintext secrets.
	viewsJSON, _ := json.Marshal([]*alert.AlertChannelView{tgView, whView, smtpView})
	for _, secret := range []string{tgToken, hmacSecret, bearerToken, "smtp_secret_password"} {
		if strings.Contains(string(viewsJSON), secret) {
			t.Fatalf("channel views leaked secret %q: %s", secret, string(viewsJSON))
		}
	}

	// Partial UpdateChannel without config preserves encrypted secrets.
	updatedWh, err := svc.UpdateChannel(ctx, whView.ID, alert.ChannelInput{
		Name: strPtr("Ops Webhook Renamed"),
	})
	if err != nil || updatedWh.Name != "Ops Webhook Renamed" {
		t.Fatalf("UpdateChannel partial = (%+v, %v)", updatedWh, err)
	}

	// TestChannel succeeds across all 3 channels.
	for _, chID := range []string{tgView.ID, whView.ID, smtpView.ID} {
		if err := svc.TestChannel(ctx, chID); err != nil {
			t.Fatalf("TestChannel(%s): %v", chID, err)
		}
	}
	if len(getSMTPMsgs()) != 1 {
		t.Fatalf("expected 1 SMTP test message, got %d", len(getSMTPMsgs()))
	}

	// Create AlertRules for node.offline and node.online.
	offlineRule := &domain.AlertRule{
		Name:          "Node Offline Rule",
		EventType:     domain.EventNodeOffline,
		ThresholdJSON: `{"cooldown_sec":10}`,
		ChannelIDs:    []string{tgView.ID, whView.ID, smtpView.ID},
		Enabled:       true,
	}
	onlineRule := &domain.AlertRule{
		Name:          "Node Online Rule",
		EventType:     domain.EventNodeOnline,
		ThresholdJSON: `{"cooldown_sec":10}`,
		ChannelIDs:    []string{whView.ID},
		Enabled:       true,
	}
	if err := st.CreateAlertRule(ctx, offlineRule); err != nil {
		t.Fatalf("CreateAlertRule(offline): %v", err)
	}
	if err := st.CreateAlertRule(ctx, onlineRule); err != nil {
		t.Fatalf("CreateAlertRule(online): %v", err)
	}

	// Test cooldown deduplication for same machine_id vs distinct machine_id.
	whMu.Lock()
	whHits = nil
	whMu.Unlock()

	bus.Publish(domain.Event{
		ID:        uuid.NewString(),
		Type:      domain.EventNodeOffline,
		Timestamp: time.Now().UTC(),
		Payload:   map[string]any{"machine_id": "m-cool-1", "machine_name": "edge-cool-1"},
	})
	// Immediate duplicate for same machine_id must be suppressed by 10s cooldown.
	bus.Publish(domain.Event{
		ID:        uuid.NewString(),
		Type:      domain.EventNodeOffline,
		Timestamp: time.Now().UTC(),
		Payload:   map[string]any{"machine_id": "m-cool-1", "machine_name": "edge-cool-1"},
	})
	// Different machine_id must NOT be suppressed.
	bus.Publish(domain.Event{
		ID:        uuid.NewString(),
		Type:      domain.EventNodeOffline,
		Timestamp: time.Now().UTC(),
		Payload:   map[string]any{"machine_id": "m-cool-2", "machine_name": "edge-cool-2"},
	})

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		evs, _ := st.ListAlertEvents(ctx, 20)
		if len(evs) >= 2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)

	whMu.Lock()
	gotWH := len(whHits)
	whMu.Unlock()
	if gotWH != 2 {
		t.Fatalf("expected 2 webhook deliveries (1 suppressed by cooldown), got %d", gotWH)
	}
	if len(getSMTPMsgs()) != 3 { // 1 test + 2 offline deliveries
		t.Fatalf("expected 3 SMTP deliveries total, got %d", len(getSMTPMsgs()))
	}

	// Test Hub offline grace period cancellation on fast reconnect (< grace)
	// and real offline -> online notification (> grace).
	const machTok = "grace-test-token"
	m := &domain.Machine{Name: "grace-edge", Region: "JP", TokenHash: crypto.HashToken(machTok)}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatalf("CreateMachine: %v", err)
	}
	hub := cluster.NewHub(
		st,
		compiler.NewCompiler(),
		cluster.WithHookBus(bus),
		cluster.WithOfflineGracePeriod(250*time.Millisecond),
	)
	defer func() { _ = hub.Close() }()

	wsSrv := httptest.NewServer(http.HandlerFunc(hub.HandleWS))
	defer wsSrv.Close()
	wsURL := "ws" + strings.TrimPrefix(wsSrv.URL, "http")

	dialAgent := func() *websocket.Conn {
		c, _, err := websocket.DefaultDialer.Dial(wsURL, nil)
		if err != nil {
			t.Fatalf("dial hub ws: %v", err)
		}
		env, err := protocol.NewEnvelope(protocol.TypeAuthHello, m.ID, protocol.AuthHelloPayload{
			MachineToken:   machTok,
			AgentVersion:   "0.4.0",
			AppliedVersion: 0,
		})
		if err != nil {
			t.Fatalf("NewEnvelope: %v", err)
		}
		b, err := protocol.EncodeEnvelope(env)
		if err != nil {
			t.Fatalf("EncodeEnvelope: %v", err)
		}
		if err := c.WriteMessage(websocket.TextMessage, b); err != nil {
			t.Fatalf("WriteMessage: %v", err)
		}
		if _, _, err := c.ReadMessage(); err != nil {
			t.Fatalf("ReadMessage welcome: %v", err)
		}
		return c
	}

	// Connect and immediately disconnect + reconnect within 80ms (< 250ms grace).
	c1 := dialAgent()
	_ = c1.Close()
	time.Sleep(50 * time.Millisecond)
	c2 := dialAgent()

	// Wait past grace period; neither node.offline nor node.online should fire for m.ID.
	time.Sleep(350 * time.Millisecond)
	evs, _ := st.ListAlertEvents(ctx, 50)
	for _, ev := range evs {
		if ev.MachineID != nil && *ev.MachineID == m.ID {
			t.Fatalf("unexpected alert event %+v after fast reconnect within grace period", ev)
		}
	}

	// Now close c2 and wait > 250ms -> EventNodeOffline must fire.
	_ = c2.Close()
	deadline = time.Now().Add(3 * time.Second)
	var sawOffline bool
	for time.Now().Before(deadline) {
		evs, _ = st.ListAlertEvents(ctx, 50)
		for _, ev := range evs {
			if ev.MachineID != nil && *ev.MachineID == m.ID && ev.EventType == domain.EventNodeOffline {
				sawOffline = true
				break
			}
		}
		if sawOffline {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !sawOffline {
		t.Fatalf("expected EventNodeOffline after grace period elapsed")
	}

	// Reconnect after offline alert fired -> EventNodeOnline must fire!
	c3 := dialAgent()
	defer c3.Close()
	deadline = time.Now().Add(3 * time.Second)
	var sawOnline bool
	for time.Now().Before(deadline) {
		evs, _ = st.ListAlertEvents(ctx, 50)
		for _, ev := range evs {
			if ev.MachineID != nil && *ev.MachineID == m.ID && ev.EventType == domain.EventNodeOnline {
				sawOnline = true
				break
			}
		}
		if sawOnline {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !sawOnline {
		t.Fatalf("expected EventNodeOnline on reconnect after EventNodeOffline fired")
	}

	// Verify Telegram delivery failure scrubs bot_token from error and records delivery_status="failed".
	tgMu.Lock()
	tgFail = true
	tgMu.Unlock()

	err = svc.TestChannel(ctx, tgView.ID)
	if err == nil {
		t.Fatalf("expected Telegram error when server returns 502")
	}
	if strings.Contains(err.Error(), tgToken) {
		t.Fatalf("Telegram error leaked bot_token: %v", err)
	}

	bus.Publish(domain.Event{
		ID:        uuid.NewString(),
		Type:      domain.EventNodeOffline,
		Timestamp: time.Now().UTC(),
		Payload:   map[string]any{"machine_id": "m-tg-fail", "machine_name": "edge-tg-fail"},
	})
	deadline = time.Now().Add(3 * time.Second)
	var sawFailed bool
	for time.Now().Before(deadline) {
		evs, _ = st.ListAlertEvents(ctx, 50)
		for _, ev := range evs {
			if ev.MachineID != nil && *ev.MachineID == "m-tg-fail" && ev.DeliveryStatus == "failed" {
				if strings.Contains(ev.DeliveryError, tgToken) {
					t.Fatalf("persisted delivery_error leaked bot_token: %s", ev.DeliveryError)
				}
				sawFailed = true
				break
			}
		}
		if sawFailed {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !sawFailed {
		t.Fatalf("expected persisted failed AlertEvent when Telegram delivery fails")
	}
}

func TestAlertService_ConfigValidation(t *testing.T) {
	ctx := context.Background()
	st := openAlertTestStore(t)
	key, _ := crypto.DeriveKey("alert-validation-secret")
	svc := alert.NewService(st, key, nil)
	defer func() { _ = svc.Close() }()

	strPtr := func(s string) *string { return &s }
	typePtr := func(tp domain.AlertChannelType) *domain.AlertChannelType { return &tp }

	cases := []struct {
		name string
		in   alert.ChannelInput
	}{
		{
			name: "empty telegram token",
			in: alert.ChannelInput{
				Name:   strPtr("tg-bad"),
				Type:   typePtr(domain.AlertChannelTelegram),
				Config: map[string]any{"bot_token": "", "chat_id": "123"},
			},
		},
		{
			name: "non-http webhook url",
			in: alert.ChannelInput{
				Name:   strPtr("wh-bad"),
				Type:   typePtr(domain.AlertChannelWebhook),
				Config: map[string]any{"url": "ftp://example.com/hook"},
			},
		},
		{
			name: "smtp header injection",
			in: alert.ChannelInput{
				Name:   strPtr("smtp-bad"),
				Type:   typePtr(domain.AlertChannelSMTP),
				Config: map[string]any{"host": "smtp.example.com", "port": 587, "from": "a@b.com\r\nBcc: evil@x.com", "to": []string{"c@d.com"}},
			},
		},
		{
			name: "smtp invalid port",
			in: alert.ChannelInput{
				Name:   strPtr("smtp-bad-port"),
				Type:   typePtr(domain.AlertChannelSMTP),
				Config: map[string]any{"host": "smtp.example.com", "port": 99999, "from": "a@b.com", "to": []string{"c@d.com"}},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := svc.CreateChannel(ctx, tc.in)
			if !errors.Is(err, domain.ErrInvalidInput) {
				t.Fatalf("expected ErrInvalidInput, got %v", err)
			}
		})
	}
}

func TestAlertService_SendersSecretScrubbingAndHeaderValidation(t *testing.T) {
	ctx := context.Background()
	st := openAlertTestStore(t)
	masterKey, err := crypto.DeriveKey("alert-scrub-test-secret")
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}

	const (
		bearerSecret = "wh_bearer_secret_987654"
		hmacSecret   = "wh_hmac_secret_123456"
		tgToken      = "123456:ABC/DEF+XYZ"
	)

	// 1. Webhook echoing Authorization and HMAC secret on HTTP 400.
	whFailSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "denied auth="+r.Header.Get("Authorization")+" hmac="+hmacSecret, http.StatusBadRequest)
	}))
	defer whFailSrv.Close()

	whErr := alert.SendWebhook(ctx, nil, alert.WebhookConfig{
		URL:         whFailSrv.URL + "/hook",
		HMACSecret:  hmacSecret,
		BearerToken: bearerSecret,
	}, alert.AlertPayload{
		EventType: "node.offline",
		Severity:  "critical",
		Title:     "Test",
		Message:   "Test",
	})
	if whErr == nil || !strings.Contains(whErr.Error(), "webhook HTTP 400") {
		t.Fatalf("expected webhook HTTP 400 error, got %v", whErr)
	}
	if strings.Contains(whErr.Error(), bearerSecret) || strings.Contains(whErr.Error(), hmacSecret) {
		t.Fatalf("SendWebhook leaked secrets in non-2xx error: %v", whErr)
	}
	if !strings.Contains(whErr.Error(), "[REDACTED]") {
		t.Fatalf("SendWebhook error missing [REDACTED] marker: %v", whErr)
	}

	// 2. Webhook invalid header names rejected by SendWebhook and CreateChannel.
	for _, badHeader := range []string{"Bad Header: foo", "X Bad", "X:Y", "", "X\r\nEvil"} {
		if err := alert.SendWebhook(ctx, nil, alert.WebhookConfig{
			URL:     whFailSrv.URL,
			Headers: map[string]string{badHeader: "val"},
		}, alert.AlertPayload{Title: "t"}); err == nil {
			t.Fatalf("expected SendWebhook to reject invalid header %q", badHeader)
		}
	}

	// 3. Telegram token containing '/' and '+' must be scrubbed in both raw and URL-escaped forms.
	var tgMode int
	tgFailSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tgMode == 0 {
			http.Error(w, "invalid path "+r.URL.EscapedPath(), http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":false,"description":"rejected ` + r.URL.EscapedPath() + `"}`))
	}))
	defer tgFailSrv.Close()

	for _, mode := range []int{0, 1} {
		tgMode = mode
		tgErr := alert.SendTelegram(ctx, nil, alert.TelegramConfig{
			BotToken:   tgToken,
			ChatID:     "-100999",
			APIBaseURL: tgFailSrv.URL,
		}, alert.AlertPayload{
			EventType: "node.offline",
			Severity:  "critical",
			Title:     "Test",
		})
		if tgErr == nil {
			t.Fatalf("expected telegram error in mode %d", mode)
		}
		if strings.Contains(tgErr.Error(), tgToken) || strings.Contains(tgErr.Error(), "123456:ABC%2FDEF+XYZ") {
			t.Fatalf("SendTelegram mode %d leaked bot_token: %v", mode, tgErr)
		}
		if !strings.Contains(tgErr.Error(), "[REDACTED]") {
			t.Fatalf("SendTelegram mode %d missing [REDACTED] marker: %v", mode, tgErr)
		}
	}

	// 4. Verify HookBus -> alert.Service persists scrubbed delivery_error in alert_events.
	tgMode = 0
	bus := entitlement.NewHookBus(32)
	svc := alert.NewService(st, masterKey, bus)
	t.Cleanup(func() {
		bus.Close()
		_ = svc.Close()
	})

	strPtr := func(s string) *string { return &s }
	typePtr := func(tp domain.AlertChannelType) *domain.AlertChannelType { return &tp }

	if _, err := svc.CreateChannel(ctx, alert.ChannelInput{
		Name: strPtr("bad-wh-hdr"),
		Type: typePtr(domain.AlertChannelWebhook),
		Config: map[string]any{
			"url":     whFailSrv.URL,
			"headers": map[string]any{"Bad Header: foo": "bar"},
		},
	}); !errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected ErrInvalidInput for invalid webhook header name, got %v", err)
	}

	whCh, err := svc.CreateChannel(ctx, alert.ChannelInput{
		Name: strPtr("wh-scrub"),
		Type: typePtr(domain.AlertChannelWebhook),
		Config: map[string]any{
			"url":          whFailSrv.URL + "/hook",
			"hmac_secret":  hmacSecret,
			"bearer_token": bearerSecret,
		},
	})
	if err != nil {
		t.Fatalf("CreateChannel(wh): %v", err)
	}
	tgCh, err := svc.CreateChannel(ctx, alert.ChannelInput{
		Name: strPtr("tg-scrub"),
		Type: typePtr(domain.AlertChannelTelegram),
		Config: map[string]any{
			"bot_token":    tgToken,
			"chat_id":      "42",
			"api_base_url": tgFailSrv.URL,
		},
	})
	if err != nil {
		t.Fatalf("CreateChannel(tg): %v", err)
	}

	if err := st.CreateAlertRule(ctx, &domain.AlertRule{
		Name:          "Scrub Rule",
		EventType:     domain.EventNodeOffline,
		ThresholdJSON: `{"cooldown_sec":1}`,
		ChannelIDs:    []string{whCh.ID, tgCh.ID},
		Enabled:       true,
	}); err != nil {
		t.Fatalf("CreateAlertRule: %v", err)
	}

	bus.Publish(domain.Event{
		ID:        uuid.NewString(),
		Type:      domain.EventNodeOffline,
		Timestamp: time.Now().UTC(),
		Payload:   map[string]any{"machine_id": "m-scrub-1"},
	})

	deadline := time.Now().Add(3 * time.Second)
	var found bool
	for time.Now().Before(deadline) {
		evs, _ := st.ListAlertEvents(ctx, 20)
		for _, ev := range evs {
			if ev.MachineID != nil && *ev.MachineID == "m-scrub-1" && ev.DeliveryStatus == "failed" {
				for _, leaked := range []string{bearerSecret, hmacSecret, tgToken, "123456:ABC%2FDEF+XYZ"} {
					if strings.Contains(ev.DeliveryError, leaked) {
						t.Fatalf("persisted delivery_error leaked %q: %s", leaked, ev.DeliveryError)
					}
				}
				found = true
				break
			}
		}
		if found {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !found {
		t.Fatalf("expected persisted failed alert event with scrubbed delivery_error")
	}
}

func TestAlertService_UpdateChannelDecryptFailureDoesNotOverwrite(t *testing.T) {
	ctx := context.Background()
	st := openAlertTestStore(t)
	masterKey, err := crypto.DeriveKey("alert-decrypt-err-secret")
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	svc := alert.NewService(st, masterKey, nil)
	defer func() { _ = svc.Close() }()

	strPtr := func(s string) *string { return &s }
	typePtr := func(tp domain.AlertChannelType) *domain.AlertChannelType { return &tp }

	tgCh, err := svc.CreateChannel(ctx, alert.ChannelInput{
		Name: strPtr("tg-corrupt"),
		Type: typePtr(domain.AlertChannelTelegram),
		Config: map[string]any{
			"bot_token": "111:secret",
			"chat_id":   "123",
		},
	})
	if err != nil {
		t.Fatalf("CreateChannel(tg): %v", err)
	}
	whCh, err := svc.CreateChannel(ctx, alert.ChannelInput{
		Name: strPtr("wh-corrupt"),
		Type: typePtr(domain.AlertChannelWebhook),
		Config: map[string]any{
			"url":         "https://example.invalid/hook",
			"hmac_secret": "original_hmac_secret",
		},
	})
	if err != nil {
		t.Fatalf("CreateChannel(wh): %v", err)
	}

	const corruptEnc = "corrupted-ciphertext-cannot-decrypt"
	for _, id := range []string{tgCh.ID, whCh.ID} {
		rawCh, err := st.GetAlertChannel(ctx, id)
		if err != nil {
			t.Fatalf("GetAlertChannel(%s): %v", id, err)
		}
		rawCh.ConfigEnc = corruptEnc
		if err := st.UpdateAlertChannel(ctx, rawCh); err != nil {
			t.Fatalf("UpdateAlertChannel(%s): %v", id, err)
		}
	}

	// Partial update on Telegram channel must fail with decryption error (not ErrInvalidInput) and preserve ConfigEnc.
	_, err = svc.UpdateChannel(ctx, tgCh.ID, alert.ChannelInput{
		Config: map[string]any{"chat_id": "456"},
	})
	if err == nil || errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected non-ErrInvalidInput decryption failure for telegram, got %v", err)
	}
	// Partial update on Webhook channel must also fail instead of overwriting ConfigEnc with secretless config.
	_, err = svc.UpdateChannel(ctx, whCh.ID, alert.ChannelInput{
		Config: map[string]any{"url": "https://example.invalid/updated"},
	})
	if err == nil || errors.Is(err, domain.ErrInvalidInput) {
		t.Fatalf("expected non-ErrInvalidInput decryption failure for webhook, got %v", err)
	}

	for _, id := range []string{tgCh.ID, whCh.ID} {
		after, gErr := st.GetAlertChannel(ctx, id)
		if gErr != nil {
			t.Fatalf("GetAlertChannel(%s): %v", id, gErr)
		}
		if after.ConfigEnc != corruptEnc {
			t.Fatalf("channel %s ConfigEnc was overwritten on decryption failure: got %q", id, after.ConfigEnc)
		}
	}
}

func generateTestSMTPTLS(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("rand.Int: %v", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost", "127.0.0.1"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("x509.CreateCertificate: %v", err)
	}
	certObj, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("x509.ParseCertificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(certObj)

	serverTLS := &tls.Config{
		MinVersion: tls.VersionTLS12,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
	}
	return serverTLS, pool
}

func startTLSMockSMTPServer(t *testing.T, implicitTLS, advertiseSTARTTLS, failAuth bool, serverTLS *tls.Config) (host string, port int, received func() []string) {
	t.Helper()
	var (
		ln  net.Listener
		err error
	)
	if implicitTLS {
		ln, err = tls.Listen("tcp", "127.0.0.1:0", serverTLS)
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatalf("listen tls smtp: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	var (
		mu   sync.Mutex
		msgs []string
	)

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				rw := bufio.NewReadWriter(bufio.NewReader(c), bufio.NewWriter(c))
				writeLine := func(s string) {
					_, _ = rw.WriteString(s + "\r\n")
					_ = rw.Flush()
				}
				writeLine("220 mock-tls-smtp.local ESMTP ready")
				inData := false
				tlsActive := implicitTLS
				var dataBuf strings.Builder
				for {
					line, err := rw.ReadString('\n')
					if err != nil {
						return
					}
					trimmed := strings.TrimRight(line, "\r\n")
					if inData {
						if trimmed == "." {
							inData = false
							mu.Lock()
							msgs = append(msgs, dataBuf.String())
							mu.Unlock()
							dataBuf.Reset()
							writeLine("250 2.0.0 OK queued")
							continue
						}
						dataBuf.WriteString(line)
						continue
					}
					upper := strings.ToUpper(trimmed)
					switch {
					case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
						writeLine("250-mock-tls-smtp.local")
						if !tlsActive && advertiseSTARTTLS {
							writeLine("250-STARTTLS")
						}
						writeLine("250 AUTH PLAIN")
					case upper == "STARTTLS":
						if !advertiseSTARTTLS {
							writeLine("502 Command not implemented")
							continue
						}
						writeLine("220 2.0.0 Ready to start TLS")
						tlsConn := tls.Server(c, serverTLS)
						if err := tlsConn.Handshake(); err != nil {
							return
						}
						c = tlsConn
						rw = bufio.NewReadWriter(bufio.NewReader(c), bufio.NewWriter(c))
						tlsActive = true
					case strings.HasPrefix(upper, "AUTH "):
						if failAuth {
							writeLine("535 5.7.8 Authentication failed for secret_smtp_pass_tls")
							continue
						}
						writeLine("235 2.7.0 Authentication successful")
					case strings.HasPrefix(upper, "MAIL FROM:"):
						writeLine("250 2.1.0 OK")
					case strings.HasPrefix(upper, "RCPT TO:"):
						writeLine("250 2.1.5 OK")
					case upper == "DATA":
						inData = true
						writeLine("354 Start mail input; end with <CRLF>.<CRLF>")
					case upper == "QUIT":
						writeLine("221 2.0.0 Bye")
						return
					default:
						writeLine("250 OK")
					}
				}
			}(conn)
		}
	}()

	tcpAddr := ln.Addr().(*net.TCPAddr)
	return tcpAddr.IP.String(), tcpAddr.Port, func() []string {
		mu.Lock()
		defer mu.Unlock()
		cp := make([]string, len(msgs))
		copy(cp, msgs)
		return cp
	}
}

func TestAlertService_SMTPTLSAndSTARTTLS(t *testing.T) {
	ctx := context.Background()
	st := openAlertTestStore(t)
	masterKey, err := crypto.DeriveKey("alert-smtp-tls-secret")
	if err != nil {
		t.Fatalf("DeriveKey: %v", err)
	}
	serverTLS, clientPool := generateTestSMTPTLS(t)
	svc := alert.NewService(st, masterKey, nil, alert.WithSMTPTLSConfig(&tls.Config{
		RootCAs:    clientPool,
		MinVersion: tls.VersionTLS12,
	}))
	defer func() { _ = svc.Close() }()

	strPtr := func(s string) *string { return &s }
	typePtr := func(tp domain.AlertChannelType) *domain.AlertChannelType { return &tp }

	// 1. Implicit TLS (tls_mode: "tls").
	tlsHost, tlsPort, getTLSMsgs := startTLSMockSMTPServer(t, true, false, false, serverTLS)
	tlsCh, err := svc.CreateChannel(ctx, alert.ChannelInput{
		Name: strPtr("smtp-tls"),
		Type: typePtr(domain.AlertChannelSMTP),
		Config: map[string]any{
			"host":     tlsHost,
			"port":     tlsPort,
			"username": "ops",
			"password": "secret_smtp_pass_tls",
			"from":     "alerts@edgelink.test",
			"to":       []string{"admin@edgelink.test"},
			"tls_mode": "tls",
		},
	})
	if err != nil {
		t.Fatalf("CreateChannel(smtp tls): %v", err)
	}
	if err := svc.TestChannel(ctx, tlsCh.ID); err != nil {
		t.Fatalf("TestChannel(smtp tls): %v", err)
	}
	if len(getTLSMsgs()) != 1 {
		t.Fatalf("expected 1 implicit TLS SMTP message, got %d", len(getTLSMsgs()))
	}

	// 2. STARTTLS (tls_mode: "starttls").
	stHost, stPort, getSTMsgs := startTLSMockSMTPServer(t, false, true, false, serverTLS)
	stCh, err := svc.CreateChannel(ctx, alert.ChannelInput{
		Name: strPtr("smtp-starttls"),
		Type: typePtr(domain.AlertChannelSMTP),
		Config: map[string]any{
			"host":     stHost,
			"port":     stPort,
			"username": "ops",
			"password": "secret_smtp_pass_tls",
			"from":     "alerts@edgelink.test",
			"to":       []string{"admin@edgelink.test"},
			"tls_mode": "starttls",
		},
	})
	if err != nil {
		t.Fatalf("CreateChannel(smtp starttls): %v", err)
	}
	if err := svc.TestChannel(ctx, stCh.ID); err != nil {
		t.Fatalf("TestChannel(smtp starttls): %v", err)
	}
	if len(getSTMsgs()) != 1 {
		t.Fatalf("expected 1 STARTTLS SMTP message, got %d", len(getSTMsgs()))
	}

	// 3. STARTTLS required when server does not advertise STARTTLS -> fails cleanly.
	noSTHost, noSTPort, _ := startTLSMockSMTPServer(t, false, false, false, serverTLS)
	noSTCh, err := svc.CreateChannel(ctx, alert.ChannelInput{
		Name: strPtr("smtp-no-starttls"),
		Type: typePtr(domain.AlertChannelSMTP),
		Config: map[string]any{
			"host":     noSTHost,
			"port":     noSTPort,
			"from":     "alerts@edgelink.test",
			"to":       []string{"admin@edgelink.test"},
			"tls_mode": "starttls",
		},
	})
	if err != nil {
		t.Fatalf("CreateChannel(smtp no starttls): %v", err)
	}
	if err := svc.TestChannel(ctx, noSTCh.ID); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("expected STARTTLS capability error, got %v", err)
	}

	// 4. Implicit TLS auth failure scrubs password.
	badAuthHost, badAuthPort, _ := startTLSMockSMTPServer(t, true, false, true, serverTLS)
	badAuthCh, err := svc.CreateChannel(ctx, alert.ChannelInput{
		Name: strPtr("smtp-tls-badauth"),
		Type: typePtr(domain.AlertChannelSMTP),
		Config: map[string]any{
			"host":     badAuthHost,
			"port":     badAuthPort,
			"username": "ops",
			"password": "secret_smtp_pass_tls",
			"from":     "alerts@edgelink.test",
			"to":       []string{"admin@edgelink.test"},
			"tls_mode": "tls",
		},
	})
	if err != nil {
		t.Fatalf("CreateChannel(smtp tls badauth): %v", err)
	}
	authErr := svc.TestChannel(ctx, badAuthCh.ID)
	if authErr == nil {
		t.Fatalf("expected SMTP 535 auth error")
	}
	if strings.Contains(authErr.Error(), "secret_smtp_pass_tls") {
		t.Fatalf("SMTP TLS auth error leaked password: %v", authErr)
	}
}
