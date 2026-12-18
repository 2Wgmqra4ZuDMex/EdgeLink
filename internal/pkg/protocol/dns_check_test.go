package protocol

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDNSCheckWireCompatibility(t *testing.T) {
	// Previous-release frames decode with the capability off and no report.
	var hello AuthHelloPayload
	if err := json.Unmarshal([]byte(`{"machine_token":"t","agent_version":"v0.6.10","hostname":"h","os":"linux","arch":"amd64","applied_version":3}`), &hello); err != nil || hello.DNSAutoV1 {
		t.Fatalf("legacy hello = %+v, %v", hello, err)
	}
	var welcome AuthWelcomePayload
	if err := json.Unmarshal([]byte(`{"machine_id":"m","heartbeat_interval_sec":15,"need_full_sync":true}`), &welcome); err != nil || welcome.DNSAutoV1 {
		t.Fatalf("legacy welcome = %+v, %v", welcome, err)
	}
	var hb HeartbeatTelemetryPayload
	if err := json.Unmarshal([]byte(`{"cpu_pct":1,"dns_alive":true,"applied_version":2}`), &hb); err != nil || hb.DNSCheck != nil || !hb.DNSAlive {
		t.Fatalf("legacy heartbeat = %+v, %v", hb, err)
	}

	// Zero values are omitted so a new peer looks exactly like the old one.
	for name, v := range map[string]any{
		"hello":     AuthHelloPayload{MachineToken: "t"},
		"welcome":   AuthWelcomePayload{MachineID: "m"},
		"heartbeat": HeartbeatTelemetryPayload{AppliedVersion: 1},
	} {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "dns_auto_v1") || strings.Contains(string(b), "dns_check") {
			t.Fatalf("%s must omit new zero-valued fields: %s", name, b)
		}
	}

	// New fields round-trip with snake_case keys.
	report := &DNSCheckReport{
		Version: 2, Seq: 7, Kind: "apply", Method: "tcp_only", ChoiceReason: "udp_failed",
		UDP: "timeout", TCP: "ok", Standard: "", TCPOnly: "ok", Local: "ok", Detail: "slow",
		Passed: 1, Total: 2, ElapsedMS: 5300, OmittedOptions: []string{"discard-timeout"},
	}
	b, err := json.Marshal(HeartbeatTelemetryPayload{AppliedVersion: 2, DNSCheck: report})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"dns_check"`, `"tcp_only":"ok"`, `"choice_reason":"udp_failed"`, `"omitted_options":["discard-timeout"]`, `"elapsed_ms":5300`, `"seq":7`} {
		if !strings.Contains(string(b), key) {
			t.Fatalf("heartbeat JSON missing %s: %s", key, b)
		}
	}
	if strings.Contains(string(b), `"standard"`) || strings.Contains(string(b), `"applied_options"`) {
		t.Fatalf("empty report fields must be omitted: %s", b)
	}
	var back HeartbeatTelemetryPayload
	if err := json.Unmarshal(b, &back); err != nil || back.DNSCheck == nil || back.DNSCheck.Method != "tcp_only" || back.DNSCheck.Passed != 1 {
		t.Fatalf("round trip = %+v, %v", back.DNSCheck, err)
	}

	// An old Center Node's struct (no dns_check field) ignores the new report.
	type oldHeartbeat struct {
		AppliedVersion int64 `json:"applied_version"`
		DNSAlive       bool  `json:"dns_alive,omitempty"`
	}
	var old oldHeartbeat
	if err := json.Unmarshal(b, &old); err != nil || old.AppliedVersion != 2 {
		t.Fatalf("old decoder = %+v, %v", old, err)
	}
	if DNSCheckAction != "check_dns" || DNSReapplyAction != "reapply_dns" {
		t.Fatal("control action names changed")
	}
}
