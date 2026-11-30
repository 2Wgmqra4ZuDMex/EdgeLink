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
				ActiveConns:    42,
				AppliedVersion: 4,
			},
			verify: func(t *testing.T, env *Envelope) {
				got, err := DecodePayload[HeartbeatTelemetryPayload](env)
				if err != nil {
					t.Fatalf("DecodePayload HeartbeatTelemetry failed: %v", err)
				}
				if got.ActiveConns != 42 || !got.SingboxAlive {
					t.Fatalf("unexpected HeartbeatTelemetryPayload: %+v", got)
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
				SessionID:  "ops-1",
				Mode:       "reverse_ssh_tcp",
				TargetAddr: "127.0.0.1:22",
				TTLSec:     300,
				OperatorID: "admin-1",
			},
			verify: func(t *testing.T, env *Envelope) {
				got, err := DecodePayload[OpsSessionOpenPayload](env)
				if err != nil {
					t.Fatalf("DecodePayload OpsSessionOpen failed: %v", err)
				}
				if got.TargetAddr != "127.0.0.1:22" || got.TTLSec != 300 {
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
