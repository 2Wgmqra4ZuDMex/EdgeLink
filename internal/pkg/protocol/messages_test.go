package protocol

import (
	"encoding/json"
	"testing"
)

func TestEnvelopeRoundtripAll11Types(t *testing.T) {
	cases := []struct {
		msgType string
		payload any
		verify  func(t *testing.T, env *Envelope)
	}{
		{
			msgType: TypeAuthHello,
			payload: AuthHelloPayload{
				MachineToken:   "tok_123",
				AgentVersion:   "0.1.0",
				Hostname:       "edge-hk-01",
				OS:             "linux",
				Arch:           "amd64",
				NginxVersion:   "1.26.0",
				SingboxVersion: "1.11.0",
				UnboundVersion: "1.20.0",
				AppliedVersion: 3,
			},
			verify: func(t *testing.T, env *Envelope) {
				got, err := DecodePayload[AuthHelloPayload](env)
				if err != nil {
					t.Fatalf("DecodePayload AuthHello failed: %v", err)
				}
				if got.MachineToken != "tok_123" || got.AppliedVersion != 3 || got.UnboundVersion != "1.20.0" {
					t.Fatalf("unexpected AuthHelloPayload: %+v", got)
				}
			},
		},
		{
			msgType: TypeAuthWelcome,
			payload: AuthWelcomePayload{
				MachineID:            "m_01",
				HeartbeatIntervalSec: 15,
				NeedFullSync:         true,
				DesiredVersion:       4,
			},
			verify: func(t *testing.T, env *Envelope) {
				got, err := DecodePayload[AuthWelcomePayload](env)
				if err != nil {
					t.Fatalf("DecodePayload AuthWelcome failed: %v", err)
				}
				if got.MachineID != "m_01" || !got.NeedFullSync || got.DesiredVersion != 4 {
					t.Fatalf("unexpected AuthWelcomePayload: %+v", got)
				}
			},
		},
		{
			msgType: TypeHeartbeatTelemetry,
			payload: HeartbeatTelemetryPayload{
				CPUPct:         12.5,
				MemUsedBytes:   256 << 20,
				MemTotalBytes:  1024 << 20,
				UptimeSec:      3600,
				NginxAlive:     true,
				SingboxAlive:   true,
				DNSAlive:       true,
				ActiveConns:    42,
				AppliedVersion: 4,
				Tunnels: []TunnelTelemetry{
					{ID: "tun-1", Status: "connected", LatencyMS: 23},
					{ID: "tun-2", Status: "error", LatencyMS: 0, LastError: "dial timeout"},
				},
			},
			verify: func(t *testing.T, env *Envelope) {
				got, err := DecodePayload[HeartbeatTelemetryPayload](env)
				if err != nil {
					t.Fatalf("DecodePayload HeartbeatTelemetry failed: %v", err)
				}
				if got.ActiveConns != 42 || !got.SingboxAlive || !got.DNSAlive || len(got.Tunnels) != 2 {
					t.Fatalf("unexpected HeartbeatTelemetryPayload: %+v", got)
				}
				if got.Tunnels[0].ID != "tun-1" || got.Tunnels[0].Status != "connected" || got.Tunnels[0].LatencyMS != 23 {
					t.Fatalf("unexpected Tunnels[0]: %+v", got.Tunnels[0])
				}
				if got.Tunnels[1].LastError != "dial timeout" {
					t.Fatalf("unexpected Tunnels[1]: %+v", got.Tunnels[1])
				}
			},
		},
		{
			msgType: TypeSyncDesiredState,
			payload: SyncDesiredStatePayload{
				DesiredVersion: 5,
				Certs: []DesiredCert{{
					ID: "c1", CertPEM: "CERT", KeyPEM: "KEY", PathCert: "/etc/ssl/c.pem", PathKey: "/etc/ssl/k.pem", SHA256: "abc",
				}},
				Nginx: &DesiredNginx{
					Sites:        []DesiredNginxFile{{Name: "default.conf", Content: "server {}", SHA256: "def"}},
					ReloadPolicy: "atomic",
				},
				DNS: &DesiredDNS{
					Mode: "unbound_local", ConfigText: "server:", ListenAddr: "127.0.0.1:53", SHA256: "ghi",
				},
				Tunnels: []DesiredTunnel{{
					ID: "tun1", Role: "client", Transport: "wireguard", Endpoint: "1.2.3.4:51820", LocalPort: 20001, TargetAddr: "127.0.0.1:10001", Secret: "sec",
				}},
				Singbox: &DesiredSingbox{
					ConfigJSON: json.RawMessage(`{"inbounds":[]}`),
					SHA256:     "jkl",
				},
			},
			verify: func(t *testing.T, env *Envelope) {
				got, err := DecodePayload[SyncDesiredStatePayload](env)
				if err != nil {
					t.Fatalf("DecodePayload SyncDesiredState failed: %v", err)
				}
				if got.DesiredVersion != 5 || got.Singbox == nil || got.Singbox.SHA256 != "jkl" || len(got.Tunnels) != 1 {
					t.Fatalf("unexpected SyncDesiredStatePayload: %+v", got)
				}
			},
		},
		{
			msgType: TypeApplyResult,
			payload: ApplyResultPayload{
				DesiredVersion: 5,
				AppliedVersion: 5,
				Status:         "applied",
				Steps: map[string]ApplyStepResult{
					"singbox": {Status: "ok", DurationMS: 120},
				},
			},
			verify: func(t *testing.T, env *Envelope) {
				got, err := DecodePayload[ApplyResultPayload](env)
				if err != nil {
					t.Fatalf("DecodePayload ApplyResult failed: %v", err)
				}
				if got.Status != "applied" || got.Steps["singbox"].DurationMS != 120 {
					t.Fatalf("unexpected ApplyResultPayload: %+v", got)
				}
			},
		},
		{
			msgType: TypeTrafficReport,
			payload: TrafficReportPayload{
				ReportID:    "rep-001",
				WindowStart: 1000,
				WindowEnd:   1060,
				Records: []TrafficRecordPayload{
					{UserUUID: "u-1", InboundTag: "vless-in", UpBytes: 100, DownBytes: 200},
				},
			},
			verify: func(t *testing.T, env *Envelope) {
				got, err := DecodePayload[TrafficReportPayload](env)
				if err != nil {
					t.Fatalf("DecodePayload TrafficReport failed: %v", err)
				}
				if got.ReportID != "rep-001" || len(got.Records) != 1 || got.Records[0].DownBytes != 200 {
					t.Fatalf("unexpected TrafficReportPayload: %+v", got)
				}
			},
		},
		{
			msgType: TypeTrafficAck,
			payload: TrafficAckPayload{
				ReportID: "rep-001",
				Accepted: true,
			},
			verify: func(t *testing.T, env *Envelope) {
				got, err := DecodePayload[TrafficAckPayload](env)
				if err != nil {
					t.Fatalf("DecodePayload TrafficAck failed: %v", err)
				}
				if got.ReportID != "rep-001" || !got.Accepted {
					t.Fatalf("unexpected TrafficAckPayload: %+v", got)
				}
			},
		},
		{
			msgType: TypeControlAction,
			payload: ControlActionPayload{
				RequestID: "req-1",
				Action:    "restart_singbox",
				Params:    map[string]string{"force": "true"},
			},
			verify: func(t *testing.T, env *Envelope) {
				got, err := DecodePayload[ControlActionPayload](env)
				if err != nil {
					t.Fatalf("DecodePayload ControlAction failed: %v", err)
				}
				if got.RequestID != "req-1" || got.Action != "restart_singbox" {
					t.Fatalf("unexpected ControlActionPayload: %+v", got)
				}
			},
		},
		{
			msgType: TypeControlAck,
			payload: ControlAckPayload{
				RequestID: "req-1",
				Action:    "restart_singbox",
				Success:   true,
				Message:   "restarted",
				Data:      json.RawMessage(`{"pid":123}`),
			},
			verify: func(t *testing.T, env *Envelope) {
				got, err := DecodePayload[ControlAckPayload](env)
				if err != nil {
					t.Fatalf("DecodePayload ControlAck failed: %v", err)
				}
				if !got.Success || got.RequestID != "req-1" {
					t.Fatalf("unexpected ControlAckPayload: %+v", got)
				}
			},
		},
		{
			msgType: TypeOpsSessionOpen,
			payload: OpsSessionOpenPayload{
				SessionID:    "ops-1",
				Mode:         "reverse_ssh_tcp",
				TargetAddr:   "127.0.0.1:22",
				TTLSec:       300,
				OperatorID:   "admin-1",
				SessionToken: "ops-tok-secret",
			},
			verify: func(t *testing.T, env *Envelope) {
				got, err := DecodePayload[OpsSessionOpenPayload](env)
				if err != nil {
					t.Fatalf("DecodePayload OpsSessionOpen failed: %v", err)
				}
				if got.TargetAddr != "127.0.0.1:22" || got.TTLSec != 300 || got.SessionToken != "ops-tok-secret" {
					t.Fatalf("unexpected OpsSessionOpenPayload: %+v", got)
				}
			},
		},
		{
			msgType: TypeOpsSessionClose,
			payload: OpsSessionClosePayload{
				SessionID:  "ops-1",
				Mode:       "reverse_ssh_tcp",
				Reason:     "ttl_expired",
				OperatorID: "admin-1",
			},
			verify: func(t *testing.T, env *Envelope) {
				got, err := DecodePayload[OpsSessionClosePayload](env)
				if err != nil {
					t.Fatalf("DecodePayload OpsSessionClose failed: %v", err)
				}
				if got.SessionID != "ops-1" || got.Reason != "ttl_expired" {
					t.Fatalf("unexpected OpsSessionClosePayload: %+v", got)
				}
			},
		},
	}

	if len(cases) != 11 {
		t.Fatalf("expected 11 message types, got %d", len(cases))
	}

	for _, tc := range cases {
		t.Run(tc.msgType, func(t *testing.T) {
			env, err := NewEnvelope(tc.msgType, "m_test", tc.payload)
			if err != nil {
				t.Fatalf("NewEnvelope failed: %v", err)
			}
			if env.ProtoVersion != CurrentProtoVersion || env.ID == "" || env.TS == 0 {
				t.Fatalf("invalid envelope metadata: %+v", env)
			}
			raw, err := EncodeEnvelope(env)
			if err != nil {
				t.Fatalf("EncodeEnvelope failed: %v", err)
			}
			decoded, err := DecodeEnvelope(raw)
			if err != nil {
				t.Fatalf("DecodeEnvelope failed: %v", err)
			}
			if decoded.Type != tc.msgType || decoded.MachineID != "m_test" {
				t.Fatalf("decoded envelope mismatch: %+v", decoded)
			}
			tc.verify(t, decoded)
		})
	}
}

func TestEnvelopeValidationErrors(t *testing.T) {
	if _, err := NewEnvelope("", "m1", nil); err == nil {
		t.Fatal("expected error for empty msgType in NewEnvelope")
	}
	if _, err := NewEnvelope("unknown.bogus_type", "m1", nil); err == nil {
		t.Fatal("expected error for unknown msgType in NewEnvelope")
	}
	if _, err := EncodeEnvelope(nil); err == nil {
		t.Fatal("expected error for nil envelope")
	}
	if _, err := EncodeEnvelope(&Envelope{ProtoVersion: 1}); err == nil {
		t.Fatal("expected error for empty type in EncodeEnvelope")
	}
	if _, err := EncodeEnvelope(&Envelope{ProtoVersion: CurrentProtoVersion, Type: "unknown.bogus_type"}); err == nil {
		t.Fatal("expected error for unknown type in EncodeEnvelope")
	}
	if _, err := EncodeEnvelope(&Envelope{ProtoVersion: 0, Type: TypeAuthHello}); err == nil {
		t.Fatal("expected error for proto_version=0 in EncodeEnvelope")
	}
	if _, err := EncodeEnvelope(&Envelope{ProtoVersion: 99, Type: TypeAuthHello}); err == nil {
		t.Fatal("expected error for unsupported proto_version in EncodeEnvelope")
	}

	for _, bad := range [][]byte{
		nil,
		[]byte(`{}`),
		[]byte(`{"proto_version":2,"type":"auth.hello"}`),
		[]byte(`{"proto_version":1,"type":""}`),
		[]byte(`{"proto_version":1,"type":"unknown.bogus_type"}`),
		[]byte(`{not-json`),
	} {
		if _, err := DecodeEnvelope(bad); err == nil {
			t.Fatalf("expected DecodeEnvelope to reject %q", string(bad))
		}
	}

	if _, err := DecodePayload[AuthHelloPayload](nil); err == nil {
		t.Fatal("expected DecodePayload to reject nil envelope")
	}
	if _, err := DecodePayload[AuthHelloPayload](&Envelope{Type: TypeAuthHello, Payload: nil}); err == nil {
		t.Fatal("expected DecodePayload to reject empty payload")
	}
	if _, err := DecodePayload[AuthHelloPayload](&Envelope{Type: TypeAuthHello, Payload: json.RawMessage("null")}); err == nil {
		t.Fatal("expected DecodePayload to reject null payload")
	}
}

func TestIsValidMessageType(t *testing.T) {
	validTypes := []string{
		TypeAuthHello,
		TypeAuthWelcome,
		TypeHeartbeatTelemetry,
		TypeSyncDesiredState,
		TypeApplyResult,
		TypeTrafficReport,
		TypeTrafficAck,
		TypeControlAction,
		TypeControlAck,
		TypeOpsSessionOpen,
		TypeOpsSessionClose,
	}
	for _, mt := range validTypes {
		if !IsValidMessageType(mt) {
			t.Fatalf("expected IsValidMessageType(%q) == true", mt)
		}
	}
	for _, invalid := range []string{"", "unknown.bogus_type", "AUTH.HELLO", "auth.hello "} {
		if IsValidMessageType(invalid) {
			t.Fatalf("expected IsValidMessageType(%q) == false", invalid)
		}
	}
}

func TestAdditiveFieldsBackwardsCompatibility(t *testing.T) {
	// Legacy heartbeat without dns_alive or tunnels decodes cleanly.
	legacyHB := `{"proto_version":1,"id":"e1","type":"heartbeat.telemetry","ts":1700000000,"machine_id":"m1","payload":{"cpu_pct":10.0,"mem_used_bytes":100,"mem_total_bytes":200,"uptime_sec":60,"nginx_alive":true,"singbox_alive":true,"active_conns":5,"applied_version":2}}`
	env, err := DecodeEnvelope([]byte(legacyHB))
	if err != nil {
		t.Fatalf("DecodeEnvelope legacy heartbeat failed: %v", err)
	}
	hb, err := DecodePayload[HeartbeatTelemetryPayload](env)
	if err != nil {
		t.Fatalf("DecodePayload legacy heartbeat failed: %v", err)
	}
	if hb.DNSAlive || len(hb.Tunnels) != 0 || hb.ActiveConns != 5 {
		t.Fatalf("unexpected legacy heartbeat decoded: %+v", hb)
	}

	// Zero-valued DNSAlive / Tunnels omit optional keys.
	hbBytes, err := json.Marshal(HeartbeatTelemetryPayload{ActiveConns: 1})
	if err != nil {
		t.Fatalf("json.Marshal heartbeat failed: %v", err)
	}
	var hbMap map[string]any
	if err := json.Unmarshal(hbBytes, &hbMap); err != nil {
		t.Fatalf("json.Unmarshal heartbeat map failed: %v", err)
	}
	if _, ok := hbMap["dns_alive"]; ok {
		t.Fatalf("expected dns_alive omitted when false, got %s", string(hbBytes))
	}
	if _, ok := hbMap["tunnels"]; ok {
		t.Fatalf("expected tunnels omitted when nil, got %s", string(hbBytes))
	}

	// Legacy ops.session_open without session_token decodes cleanly.
	legacyOpen := `{"proto_version":1,"id":"e2","type":"ops.session_open","ts":1700000000,"machine_id":"m1","payload":{"session_id":"s1","mode":"web_pty","target_addr":"","ttl_sec":300,"operator_id":"admin"}}`
	envOpen, err := DecodeEnvelope([]byte(legacyOpen))
	if err != nil {
		t.Fatalf("DecodeEnvelope legacy ops_open failed: %v", err)
	}
	openP, err := DecodePayload[OpsSessionOpenPayload](envOpen)
	if err != nil {
		t.Fatalf("DecodePayload legacy ops_open failed: %v", err)
	}
	if openP.SessionToken != "" || openP.SessionID != "s1" {
		t.Fatalf("unexpected legacy OpsSessionOpenPayload: %+v", openP)
	}

	// Legacy SyncDesiredStatePayload without net_tune or new DesiredTunnel fields decodes cleanly.
	legacyDesired := `{"proto_version":1,"id":"e3","type":"sync.desired_state","ts":1700000000,"machine_id":"m1","payload":{"desired_version":2,"tunnels":[{"id":"tun1","role":"server","transport":"wss_yamux","endpoint":"wss://a.example/ws","local_port":20001,"target_addr":"127.0.0.1:10001","secret":"sec"}]}}`
	envDesired, err := DecodeEnvelope([]byte(legacyDesired))
	if err != nil {
		t.Fatalf("DecodeEnvelope legacy sync.desired_state failed: %v", err)
	}
	ds, err := DecodePayload[SyncDesiredStatePayload](envDesired)
	if err != nil {
		t.Fatalf("DecodePayload legacy sync.desired_state failed: %v", err)
	}
	if ds.NetTune != nil || len(ds.Tunnels) != 1 || ds.Tunnels[0].BindAddr != "" || len(ds.Tunnels[0].Protocols) != 0 || ds.Tunnels[0].TLSInsecure != nil ||
		ds.Tunnels[0].CongestionControl != "" || ds.Tunnels[0].UpMbps != 0 || ds.Tunnels[0].DownMbps != 0 || ds.Tunnels[0].ObfsType != "" || ds.Tunnels[0].ObfsPassword != "" {
		t.Fatalf("unexpected legacy SyncDesiredStatePayload decoded: %+v", ds)
	}

	// Zero-valued NetTune, new DesiredTunnel fields, and Heartbeat NetTune* fields are omitted when marshaled.
	dsBytes, err := json.Marshal(SyncDesiredStatePayload{
		DesiredVersion: 2,
		Tunnels:        []DesiredTunnel{{ID: "tun1", Role: "server", Transport: "wss_yamux", Endpoint: "wss://a.example/ws", LocalPort: 20001, TargetAddr: "127.0.0.1:10001", Secret: "sec"}},
	})
	if err != nil {
		t.Fatalf("json.Marshal SyncDesiredStatePayload failed: %v", err)
	}
	var dsMap map[string]any
	if err := json.Unmarshal(dsBytes, &dsMap); err != nil {
		t.Fatalf("json.Unmarshal SyncDesiredStatePayload map failed: %v", err)
	}
	if _, ok := dsMap["net_tune"]; ok {
		t.Fatalf("expected net_tune omitted when nil, got %s", string(dsBytes))
	}
	tunSlice := dsMap["tunnels"].([]any)
	tunMap := tunSlice[0].(map[string]any)
	for _, k := range []string{"bind_addr", "protocols", "tls_server_name", "tls_fingerprint", "cert_path", "key_path", "tls_insecure", "congestion_control", "up_mbps", "down_mbps", "obfs_type", "obfs_password"} {
		if _, ok := tunMap[k]; ok {
			t.Fatalf("expected DesiredTunnel.%s omitted when zero, got %s", k, string(dsBytes))
		}
	}
	for _, k := range []string{"net_tune_profile", "net_tune_cc", "net_tune_qdisc", "net_tune_rmem_max", "net_tune_note"} {
		if _, ok := hbMap[k]; ok {
			t.Fatalf("expected HeartbeatTelemetryPayload.%s omitted when zero, got %s", k, string(hbBytes))
		}
	}

	// New fields round-trip cleanly.
	tlsInsecure := false
	fullDS := SyncDesiredStatePayload{
		DesiredVersion: 7,
		Tunnels: []DesiredTunnel{{
			ID:             "tun-quic",
			Role:           "client",
			Transport:      "quic_mux",
			Endpoint:       "quic://edge.example:29443",
			BindAddr:       "127.0.0.1:28443",
			LocalPort:      20002,
			TargetAddr:     "127.0.0.1:10002",
			Secret:         "sec2",
			Protocols:      []string{"tcp", "udp"},
			TLSServerName:  "edge.example",
			TLSFingerprint: "chrome",
			CertPath:          "/etc/edgelink/certs/c1/fullchain.pem",
			KeyPath:           "/etc/edgelink/certs/c1/privkey.pem",
			TLSInsecure:       &tlsInsecure,
			CongestionControl: "brutal",
			UpMbps:            50,
			DownMbps:          100,
			ObfsType:          "salamander",
			ObfsPassword:      "obfs-pw-test",
		}},
		NetTune: &DesiredNetTune{
			Profile: "bbr_fq",
			SHA256:  "deadbeef",
		},
	}
	envFull, err := NewEnvelope(TypeSyncDesiredState, "m1", fullDS)
	if err != nil {
		t.Fatalf("NewEnvelope fullDS failed: %v", err)
	}
	rawFull, err := EncodeEnvelope(envFull)
	if err != nil {
		t.Fatalf("EncodeEnvelope fullDS failed: %v", err)
	}
	decFullEnv, err := DecodeEnvelope(rawFull)
	if err != nil {
		t.Fatalf("DecodeEnvelope fullDS failed: %v", err)
	}
	decFull, err := DecodePayload[SyncDesiredStatePayload](decFullEnv)
	if err != nil {
		t.Fatalf("DecodePayload fullDS failed: %v", err)
	}
	if decFull.NetTune == nil || decFull.NetTune.Profile != "bbr_fq" || decFull.NetTune.SHA256 != "deadbeef" {
		t.Fatalf("unexpected NetTune roundtrip: %+v", decFull.NetTune)
	}
	gotTun := decFull.Tunnels[0]
	if gotTun.BindAddr != "127.0.0.1:28443" || len(gotTun.Protocols) != 2 || gotTun.Protocols[0] != "tcp" || gotTun.Protocols[1] != "udp" ||
		gotTun.TLSServerName != "edge.example" || gotTun.TLSFingerprint != "chrome" ||
		gotTun.CertPath != "/etc/edgelink/certs/c1/fullchain.pem" || gotTun.KeyPath != "/etc/edgelink/certs/c1/privkey.pem" ||
		gotTun.TLSInsecure == nil || *gotTun.TLSInsecure != false ||
		gotTun.CongestionControl != "brutal" || gotTun.UpMbps != 50 || gotTun.DownMbps != 100 ||
		gotTun.ObfsType != "salamander" || gotTun.ObfsPassword != "obfs-pw-test" {
		t.Fatalf("unexpected DesiredTunnel roundtrip: %+v", gotTun)
	}

	fullHB := HeartbeatTelemetryPayload{
		ActiveConns:    3,
		NetTuneProfile: "bbr_cake",
		NetTuneCC:      "bbr",
		NetTuneQdisc:   "fq",
		NetTuneRmemMax: 16777216,
		NetTuneNote:    "sch_cake unavailable, fallback to fq",
	}
	envHB, err := NewEnvelope(TypeHeartbeatTelemetry, "m1", fullHB)
	if err != nil {
		t.Fatalf("NewEnvelope fullHB failed: %v", err)
	}
	rawHB, err := EncodeEnvelope(envHB)
	if err != nil {
		t.Fatalf("EncodeEnvelope fullHB failed: %v", err)
	}
	decHBEnv, err := DecodeEnvelope(rawHB)
	if err != nil {
		t.Fatalf("DecodeEnvelope fullHB failed: %v", err)
	}
	decHB, err := DecodePayload[HeartbeatTelemetryPayload](decHBEnv)
	if err != nil {
		t.Fatalf("DecodePayload fullHB failed: %v", err)
	}
	if decHB.NetTuneProfile != "bbr_cake" || decHB.NetTuneCC != "bbr" || decHB.NetTuneQdisc != "fq" ||
		decHB.NetTuneRmemMax != 16777216 || decHB.NetTuneNote != "sch_cake unavailable, fallback to fq" {
		t.Fatalf("unexpected HeartbeatTelemetryPayload NetTune roundtrip: %+v", decHB)
	}
}
