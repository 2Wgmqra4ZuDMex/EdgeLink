package cluster

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/pkg/protocol"
	"edgelink/internal/server/compiler"
)

func goodDNSReport(version int64, seq uint64) *protocol.DNSCheckReport {
	return &protocol.DNSCheckReport{
		Version: version, Seq: seq, Kind: "check", Method: "standard", ChoiceReason: "udp_ok",
		UDP: "ok", TCP: "ok", Local: "ok", Passed: 2, Total: 2, ElapsedMS: 120,
	}
}

func withDNSClock(t *testing.T, start time.Time) *time.Time {
	t.Helper()
	now := start
	prev := dnsNow
	dnsNow = func() time.Time { return now }
	t.Cleanup(func() { dnsNow = prev })
	return &now
}

func newDNSConn(auto bool) *agentConn {
	return &agentConn{connID: "c1", machineID: "m1", supportsDNSAuto: auto}
}

func TestHub_DNSCheckCurrentConnection(t *testing.T) {
	now := withDNSClock(t, time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))

	t.Run("legacy_edge_unsupported", func(t *testing.T) {
		ac := newDNSConn(false)
		ac.observeHeartbeatDNS(2, goodDNSReport(2, 1))
		v := ac.dnsCheckView(2)
		if v.AutoSupported || v.State != DNSStateUnchecked || v.StatusReason != "unsupported" || v.Method != "" {
			t.Fatalf("legacy view = %+v", v)
		}
	})

	t.Run("handshake_only_is_pending", func(t *testing.T) {
		ac := newDNSConn(true)
		v := ac.dnsCheckView(2)
		if !v.AutoSupported || v.State != DNSStateUnchecked || v.StatusReason != "pending" {
			t.Fatalf("view = %+v", v)
		}
	})

	t.Run("process_alive_only_is_pending", func(t *testing.T) {
		ac := newDNSConn(true)
		ac.observeHeartbeatDNS(2, nil)
		if v := ac.dnsCheckView(2); v.State != DNSStateUnchecked || v.StatusReason != "pending" {
			t.Fatalf("view = %+v", v)
		}
	})

	t.Run("available_then_stale", func(t *testing.T) {
		ac := newDNSConn(true)
		ac.observeHeartbeatDNS(2, goodDNSReport(2, 1))
		v := ac.dnsCheckView(2)
		if v.State != DNSStateAvailable || v.CheckedAt == nil || !v.CheckedAt.Equal(*now) {
			t.Fatalf("view = %+v", v)
		}
		*now = now.Add(11 * time.Minute)
		if v := ac.dnsCheckView(2); v.State != DNSStateUnchecked || v.StatusReason != "stale" {
			t.Fatalf("stale view = %+v", v)
		}
	})

	t.Run("wrong_version", func(t *testing.T) {
		ac := newDNSConn(true)
		ac.observeHeartbeatDNS(1, goodDNSReport(1, 1))
		if v := ac.dnsCheckView(2); v.State != DNSStateUnchecked || v.StatusReason != "version_mismatch" {
			t.Fatalf("view = %+v", v)
		}
	})

	t.Run("hub_offline_and_reconnect", func(t *testing.T) {
		st := openTestStore(t)
		ctx := context.Background()
		const tok = "dns-current-conn-token"
		m := &domain.Machine{Name: "dns-edge", TokenHash: crypto.HashToken(tok)}
		if err := st.CreateMachine(ctx, m); err != nil {
			t.Fatal(err)
		}
		hub := NewHub(st, compiler.NewCompiler(), WithAuthTimeout(2*time.Second))
		defer hub.Close()
		srv := startInMemoryHubServer(t, hub)

		if v := hub.MachineDNSCheck(m.ID, 0); v.State != DNSStateUnchecked || v.StatusReason != "offline" {
			t.Fatalf("offline view = %+v", v)
		}

		connect := func(auto bool) (*websocket.Conn, protocol.AuthWelcomePayload) {
			ws := srv.dial(t, http.Header{"X-Machine-Token": []string{tok}})
			sendEnvelope(t, ws, protocol.TypeAuthHello, "", protocol.AuthHelloPayload{MachineToken: tok, AgentVersion: "edgelink-agent/v0.6.11", DNSAutoV1: auto})
			env, err := readEnvelopeTimeout(t, ws, 2*time.Second)
			if err != nil || env.Type != protocol.TypeAuthWelcome {
				t.Fatalf("welcome: %v %v", env, err)
			}
			w, _ := protocol.DecodePayload[protocol.AuthWelcomePayload](env)
			return ws, w
		}

		wsOld, w := connect(false)
		if w.DNSAutoV1 {
			t.Fatal("welcome must not echo dns_auto_v1 to an edge that did not ask")
		}
		_ = wsOld.Close()
		waitFor(t, 2*time.Second, func() bool { return !hub.IsMachineConnected(m.ID) })

		ws, w := connect(true)
		defer ws.Close()
		if !w.DNSAutoV1 {
			t.Fatal("welcome must echo dns_auto_v1")
		}
		latest, _ := st.GetMachine(ctx, m.ID)
		desired := latest.DesiredVersion
		rep := goodDNSReport(desired, 3)
		sendEnvelope(t, ws, protocol.TypeHeartbeatTelemetry, m.ID, protocol.HeartbeatTelemetryPayload{AppliedVersion: desired, DNSCheck: rep})
		waitFor(t, 2*time.Second, func() bool { return hub.MachineDNSCheck(m.ID, desired).State == DNSStateAvailable })
		stored, _ := st.GetMachine(ctx, m.ID)
		if stored != nil && containsDNSCheck(stored.TelemetryJSON) {
			t.Fatalf("dns_check must not be persisted in telemetry_json: %s", stored.TelemetryJSON)
		}

		_ = ws.Close()
		waitFor(t, 2*time.Second, func() bool { return !hub.IsMachineConnected(m.ID) })
		ws2, _ := connect(true)
		defer ws2.Close()
		if v := hub.MachineDNSCheck(m.ID, desired); v.State != DNSStateUnchecked || v.StatusReason != "pending" {
			t.Fatalf("a new connection must not reuse the previous result: %+v", v)
		}
	})
}

func containsDNSCheck(s string) bool {
	for i := 0; i+len("dns_check") <= len(s); i++ {
		if s[i:i+len("dns_check")] == "dns_check" {
			return true
		}
	}
	return false
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not met in time")
}

func TestHub_DNSCheckEvidence(t *testing.T) {
	now := withDNSClock(t, time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC))

	cases := []struct {
		name    string
		applied int64
		mutate  func(r *protocol.DNSCheckReport)
		state   string
	}{
		{"two_of_two", 2, func(*protocol.DNSCheckReport) {}, DNSStateAvailable},
		{"one_of_two_partial", 2, func(r *protocol.DNSCheckReport) { r.Passed = 1; r.Detail = "servfail" }, DNSStateAvailable},
		{"missing_discard_timeout_is_not_failure", 2, func(r *protocol.DNSCheckReport) {
			r.Method = "tcp_only"
			r.ChoiceReason = "udp_failed"
			r.UDP = "timeout"
			r.OmittedOptions = []string{"discard-timeout"}
		}, DNSStateAvailable},
		{"tcp_only_local_failed", 2, func(r *protocol.DNSCheckReport) {
			r.Method = "tcp_only"
			r.Local = "failed"
			r.Passed = 0
			r.Reason = "local_failed"
		}, DNSStateUnavailable},
		{"tcp_only_but_only_udp_path", 2, func(r *protocol.DNSCheckReport) {
			r.Method = "tcp_only"
			r.TCP = "timeout"
		}, DNSStateUnchecked},
		{"standard_without_udp_path", 2, func(r *protocol.DNSCheckReport) { r.UDP = "timeout" }, DNSStateUnchecked},
		{"target_failed_while_old_applied", 1, func(r *protocol.DNSCheckReport) {
			r.Kind = "apply"
			r.Reason = "paths_failed"
			r.Local = "unchecked"
			r.Passed = 0
		}, DNSStateUnavailable},
		{"target_ok_but_not_yet_applied", 1, func(r *protocol.DNSCheckReport) { r.Kind = "apply"; r.Standard = "ok" }, DNSStateUnchecked},
		{"apply_requires_candidate_ok", 2, func(r *protocol.DNSCheckReport) { r.Kind = "apply"; r.Standard = "" }, DNSStateUnchecked},
		{"apply_with_candidate_ok", 2, func(r *protocol.DNSCheckReport) { r.Kind = "apply"; r.Standard = "ok" }, DNSStateAvailable},
		{"unknown_method", 2, func(r *protocol.DNSCheckReport) { r.Method = "unknown"; r.Reason = "rollback_failed" }, DNSStateUnavailable},
		{"reapply_preempted_keeps_method", 2, func(r *protocol.DNSCheckReport) {
			r.Kind = "reapply"
			r.Reason = "reapply_preempted"
			r.UDP, r.TCP, r.Local, r.Passed, r.Total, r.ElapsedMS = "", "", "", 0, 0, 0
		}, DNSStateUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ac := newDNSConn(true)
			r := goodDNSReport(2, 1)
			tc.mutate(r)
			ac.observeHeartbeatDNS(tc.applied, r)
			v := ac.dnsCheckView(2)
			if v.State != tc.state {
				t.Fatalf("state = %s (%s), want %s; report %+v", v.State, v.StatusReason, tc.state, r)
			}
			if tc.state == DNSStateUnavailable && v.Method != r.Method {
				t.Fatalf("an unavailable view must still show the kept method: %+v", v)
			}
		})
	}

	t.Run("same_measurement_follows_unrelated_bump", func(t *testing.T) {
		ac := newDNSConn(true)
		ac.observeHeartbeatDNS(2, goodDNSReport(2, 7))
		first := *ac.dnsCheckView(2).CheckedAt
		*now = now.Add(time.Minute)
		// The Center Node bumped to 3 for a non-DNS change; the edge skipped DNS
		// and re-labelled the same result.
		ac.observeHeartbeatDNS(3, goodDNSReport(3, 7))
		v := ac.dnsCheckView(3)
		if v.State != DNSStateAvailable || v.Seq != 7 || !v.CheckedAt.Equal(first) {
			t.Fatalf("same result must stay available after an unrelated bump without a new check time: %+v", v)
		}
		// A failed read-only check of the method in use follows the same way
		// and stays a failure.
		failed := goodDNSReport(3, 8)
		failed.Local, failed.Passed, failed.Reason, failed.Detail = "failed", 0, "local_failed", "timeout"
		ac.observeHeartbeatDNS(3, failed)
		relabelled := *failed
		relabelled.Version = 4
		ac.observeHeartbeatDNS(4, &relabelled)
		if v := ac.dnsCheckView(4); v.State != DNSStateUnavailable || v.Seq != 8 || v.Reason != "local_failed" {
			t.Fatalf("a running failure must stay visible after an unrelated bump: %+v", v)
		}
		// A new connection never inherits it.
		fresh := newDNSConn(true)
		fresh.observeHeartbeatDNS(3, goodDNSReport(3, 7))
		if fv := fresh.dnsCheckView(3); fv.State != DNSStateAvailable || fv.CheckedAt.Equal(first) {
			t.Fatalf("fresh connection view = %+v", fv)
		}
	})

	t.Run("malformed_reports_are_dropped", func(t *testing.T) {
		bad := []func(r *protocol.DNSCheckReport){
			func(r *protocol.DNSCheckReport) { r.Passed = 3 },
			func(r *protocol.DNSCheckReport) { r.Total = 5 },
			func(r *protocol.DNSCheckReport) { r.Passed = -1 },
			func(r *protocol.DNSCheckReport) { r.AppliedOptions = []string{"tcp-auth-query-timeout"} },
			func(r *protocol.DNSCheckReport) { r.OmittedOptions = []string{"wait-limit"} },
			func(r *protocol.DNSCheckReport) {
				r.AppliedOptions = []string{"discard-timeout"}
				r.OmittedOptions = []string{"discard-timeout"}
			},
			func(r *protocol.DNSCheckReport) { r.AppliedOptions = []string{"discard-timeout", "discard-timeout"} },
			func(r *protocol.DNSCheckReport) { r.Method = "dot" },
			func(r *protocol.DNSCheckReport) { r.Reason = "<script>" },
			func(r *protocol.DNSCheckReport) { r.Detail = "example.com" },
			func(r *protocol.DNSCheckReport) { r.Kind = "probe" },
			func(r *protocol.DNSCheckReport) { r.UDP = "forwarded" },
			func(r *protocol.DNSCheckReport) { r.ElapsedMS = -5 },
		}
		for i, mutate := range bad {
			ac := newDNSConn(true)
			r := goodDNSReport(2, 1)
			mutate(r)
			ac.observeHeartbeatDNS(2, r)
			if v := ac.dnsCheckView(2); v.State != DNSStateUnchecked || v.StatusReason != "pending" || v.Seq != 0 {
				t.Fatalf("case %d: malformed report must be dropped whole, got %+v", i, v)
			}
		}
	})

	t.Run("duplicate_seq_does_not_extend_and_out_of_order_dropped", func(t *testing.T) {
		ac := newDNSConn(true)
		ac.observeHeartbeatDNS(2, goodDNSReport(2, 5))
		first := *ac.dnsCheckView(2).CheckedAt
		*now = now.Add(9 * time.Minute)
		ac.observeHeartbeatDNS(2, goodDNSReport(2, 5))
		if v := ac.dnsCheckView(2); !v.CheckedAt.Equal(first) {
			t.Fatalf("a repeated sequence must not refresh the check time: %v vs %v", v.CheckedAt, first)
		}
		*now = now.Add(2 * time.Minute)
		if v := ac.dnsCheckView(2); v.StatusReason != "stale" {
			t.Fatalf("expected stale after 11 minutes without a new result, got %+v", v)
		}
		older := goodDNSReport(2, 4)
		older.Local = "failed"
		older.Passed = 0
		older.Reason = "local_failed"
		ac.observeHeartbeatDNS(2, older)
		if v := ac.dnsCheckView(2); v.Seq != 5 {
			t.Fatalf("out-of-order report must be dropped, got seq %d", v.Seq)
		}
		changed := goodDNSReport(2, 5)
		changed.Passed = 1
		ac.observeHeartbeatDNS(2, changed)
		if v := ac.dnsCheckView(2); v.Passed != 2 {
			t.Fatal("same sequence with different values must be dropped")
		}
		bumpedButChanged := goodDNSReport(3, 5)
		bumpedButChanged.ElapsedMS = 999
		ac.observeHeartbeatDNS(3, bumpedButChanged)
		if v := ac.dnsCheckView(3); v.Version != 2 {
			t.Fatalf("same sequence with a new version and different values must be dropped: %+v", v)
		}
		lowerVersion := goodDNSReport(1, 5)
		ac.observeHeartbeatDNS(1, lowerVersion)
		if v := ac.dnsCheckView(2); v.Version != 2 {
			t.Fatalf("a lower version must not be re-associated: %+v", v)
		}
		// A heartbeat without a report clears the display but keeps the watermark.
		ac.observeHeartbeatDNS(2, nil)
		if v := ac.dnsCheckView(2); v.StatusReason != "pending" {
			t.Fatalf("missing report must clear display: %+v", v)
		}
		ac.observeHeartbeatDNS(2, goodDNSReport(2, 5))
		if v := ac.dnsCheckView(2); v.StatusReason != "pending" {
			t.Fatal("an already seen sequence must not come back after clearing")
		}
	})
}

func TestHub_DNSControlGating(t *testing.T) {
	st := openTestStore(t)
	ctx := context.Background()
	const tok = "dns-control-token"
	m := &domain.Machine{Name: "dns-ctl", TokenHash: crypto.HashToken(tok), DNSMode: domain.DNSModeUnboundLocal}
	if err := st.CreateMachine(ctx, m); err != nil {
		t.Fatal(err)
	}
	hub := NewHub(st, compiler.NewCompiler(), WithAuthTimeout(2*time.Second))
	defer hub.Close()
	srv := startInMemoryHubServer(t, hub)

	ws := srv.dial(t, http.Header{"X-Machine-Token": []string{tok}})
	defer ws.Close()
	sendEnvelope(t, ws, protocol.TypeAuthHello, "", protocol.AuthHelloPayload{MachineToken: tok, AgentVersion: "edgelink-agent/v0.6.10"})
	if env, err := readEnvelopeTimeout(t, ws, 2*time.Second); err != nil || env.Type != protocol.TypeAuthWelcome {
		t.Fatalf("welcome: %v %v", env, err)
	}
	cctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if _, err := hub.SendDNSControl(cctx, m.ID, protocol.DNSCheckAction, 0); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("old edge must be refused, got %v", err)
	}
	if _, err := hub.SendControlAction(cctx, m.ID, protocol.DNSReapplyAction, map[string]string{"expected_version": "1"}); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("generic control path must not bypass capability: %v", err)
	}
	_ = ws.Close()
	waitFor(t, 2*time.Second, func() bool { return !hub.IsMachineConnected(m.ID) })

	// A new edge with a managed method, but the target is not applied yet.
	ws2 := srv.dial(t, http.Header{"X-Machine-Token": []string{tok}})
	defer ws2.Close()
	sendEnvelope(t, ws2, protocol.TypeAuthHello, "", protocol.AuthHelloPayload{MachineToken: tok, AgentVersion: "edgelink-agent/v0.6.11", DNSAutoV1: true})
	if env, err := readEnvelopeTimeout(t, ws2, 2*time.Second); err != nil || env.Type != protocol.TypeAuthWelcome {
		t.Fatalf("welcome: %v %v", env, err)
	}
	sendEnvelope(t, ws2, protocol.TypeHeartbeatTelemetry, m.ID, protocol.HeartbeatTelemetryPayload{AppliedVersion: 4, DNSCheck: goodDNSReport(4, 1)})
	waitFor(t, 2*time.Second, func() bool { return hub.MachineDNSCheck(m.ID, 4).State == DNSStateAvailable })
	for _, target := range []int64{0, 5} {
		cctx, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
		_, err := hub.SendDNSControl(cctx, m.ID, protocol.DNSCheckAction, target)
		cancel()
		if !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("target %d not applied on this connection must be refused before sending, got %v", target, err)
		}
	}
	if env, err := readEnvelopeTimeout(t, ws2, 200*time.Millisecond); err == nil && env.Type == protocol.TypeControlAction {
		t.Fatalf("no control action may be sent for an unapplied target: %+v", env)
	}
}
