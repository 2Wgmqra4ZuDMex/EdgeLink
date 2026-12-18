package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/pkg/protocol"
)

type fakeDNSAgent struct {
	t  *testing.T
	ws *websocket.Conn
	id string
}

func (a *fakeDNSAgent) send(kind string, payload any) {
	a.t.Helper()
	env, err := protocol.NewEnvelope(kind, a.id, payload)
	if err != nil {
		a.t.Fatal(err)
	}
	if err := a.ws.WriteJSON(env); err != nil {
		a.t.Fatal(err)
	}
}

// next reads frames until one of the wanted type arrives, recording what else came by.
func (a *fakeDNSAgent) next(want string, timeout time.Duration, seen map[string]int) (*protocol.Envelope, error) {
	deadline := time.Now().Add(timeout)
	for {
		_ = a.ws.SetReadDeadline(deadline)
		_, raw, err := a.ws.ReadMessage()
		if err != nil {
			return nil, err
		}
		env, err := protocol.DecodeEnvelope(raw)
		if err != nil {
			continue
		}
		if seen != nil {
			seen[env.Type]++
		}
		if env.Type == want {
			return env, nil
		}
	}
}

func connectFakeDNSAgent(t *testing.T, tsURL, token, machineID string, auto bool, applied int64) *fakeDNSAgent {
	t.Helper()
	ws, _, err := websocket.DefaultDialer.Dial(toWSURL(tsURL, "/agent/ws"), nil)
	if err != nil {
		t.Fatal(err)
	}
	a := &fakeDNSAgent{t: t, ws: ws, id: machineID}
	a.send(protocol.TypeAuthHello, protocol.AuthHelloPayload{MachineToken: token, AgentVersion: "edgelink-agent/v0.6.11", AppliedVersion: applied, DNSAutoV1: auto})
	env, err := a.next(protocol.TypeAuthWelcome, 2*time.Second, nil)
	if err != nil {
		t.Fatalf("welcome: %v", err)
	}
	w, _ := protocol.DecodePayload[protocol.AuthWelcomePayload](env)
	if w.DNSAutoV1 != auto {
		t.Fatalf("welcome dns_auto_v1 = %v, want %v", w.DNSAutoV1, auto)
	}
	return a
}

func TestMachineDNSCheckAPI(t *testing.T) {
	ctx := context.Background()
	srv, st, hub, _ := newTestAPIServer(t, "/ops")
	admin, _ := bootstrapAndLogin(t, srv)
	auth := map[string]string{"Authorization": "Bearer " + admin}
	const token = "dns-check-api-token"
	machine := &domain.Machine{Name: "dns-api", TokenHash: crypto.HashToken(token), DNSMode: domain.DNSModeUnboundLocal}
	if err := st.CreateMachine(ctx, machine); err != nil {
		t.Fatal(err)
	}
	stored, _ := st.GetMachine(ctx, machine.ID)
	desired := stored.DesiredVersion
	ts := httptest.NewServer(srv)
	defer ts.Close()

	control := func(action string, params map[string]string) *httptest.ResponseRecorder {
		body := map[string]any{"action": action}
		if params != nil {
			body["params"] = params
		}
		return doReq(t, srv, http.MethodPost, "/ops/api/machines/"+machine.ID+"/control", body, auth)
	}

	// A previous-release edge: no capability, actions refused, view says unsupported.
	old := connectFakeDNSAgent(t, ts.URL, token, machine.ID, false, desired)
	if r := control(protocol.DNSCheckAction, nil); r.Code != http.StatusConflict {
		t.Fatalf("old edge check_dns = %d %s", r.Code, r.Body)
	}
	var detail struct {
		domain.Machine
		DNSCheck *struct {
			State         string `json:"state"`
			StatusReason  string `json:"status_reason"`
			AutoSupported bool   `json:"auto_supported"`
		} `json:"dns_check"`
	}
	r := doReq(t, srv, http.MethodGet, "/ops/api/machines/"+machine.ID, nil, auth)
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &detail) != nil || detail.DNSCheck == nil || detail.DNSCheck.AutoSupported || detail.DNSCheck.StatusReason != "unsupported" {
		t.Fatalf("old edge detail = %d %s", r.Code, r.Body)
	}
	_ = old.ws.Close()
	waitForCond(t, func() bool { return !hub.IsMachineConnected(machine.ID) })

	agent := connectFakeDNSAgent(t, ts.URL, token, machine.ID, true, desired)
	defer agent.ws.Close()

	// No result on this connection yet: refused, not shown as verified.
	if r := control(protocol.DNSCheckAction, nil); r.Code != http.StatusConflict {
		t.Fatalf("check before any result = %d %s", r.Code, r.Body)
	}
	agent.send(protocol.TypeHeartbeatTelemetry, protocol.HeartbeatTelemetryPayload{AppliedVersion: desired, DNSAlive: true, DNSCheck: &protocol.DNSCheckReport{
		Version: desired, Seq: 1, Kind: "check", Method: "tcp_only", ChoiceReason: "udp_failed", UDP: "timeout", TCP: "ok",
		Local: "ok", Passed: 2, Total: 2, ElapsedMS: 300, OmittedOptions: []string{"discard-timeout"},
	}})
	waitForCond(t, func() bool { return hub.MachineDNSCheck(machine.ID, desired).State == "available" })

	var list []json.RawMessage
	r = doReq(t, srv, http.MethodGet, "/ops/api/machines", nil, auth)
	if r.Code != 200 || json.Unmarshal(r.Body.Bytes(), &list) != nil || len(list) != 1 {
		t.Fatalf("list = %d %s", r.Code, r.Body)
	}
	var fromList, fromDetail struct {
		ID       string          `json:"id"`
		DNSCheck json.RawMessage `json:"dns_check"`
	}
	_ = json.Unmarshal(list[0], &fromList)
	r = doReq(t, srv, http.MethodGet, "/ops/api/machines/"+machine.ID, nil, auth)
	_ = json.Unmarshal(r.Body.Bytes(), &fromDetail)
	if fromList.ID != machine.ID || string(fromList.DNSCheck) != string(fromDetail.DNSCheck) || len(fromList.DNSCheck) == 0 {
		t.Fatalf("list and detail must carry the same dns_check:\n%s\n%s", fromList.DNSCheck, fromDetail.DNSCheck)
	}
	var view map[string]any
	_ = json.Unmarshal(fromDetail.DNSCheck, &view)
	if view["state"] != "available" || view["method"] != "tcp_only" || view["checked_at"] == nil || view["auto_supported"] != true {
		t.Fatalf("view = %s", fromDetail.DNSCheck)
	}

	syncBefore := hub.MachineSyncStatus(machine.ID, desired)

	// Parameters are never accepted from the admin.
	if r := control(protocol.DNSCheckAction, map[string]string{"domain": "example.com"}); r.Code != http.StatusBadRequest {
		t.Fatalf("check with params = %d", r.Code)
	}
	if r := control(protocol.DNSReapplyAction, map[string]string{"expected_version": "99"}); r.Code != http.StatusBadRequest {
		t.Fatalf("reapply with params = %d", r.Code)
	}

	for _, action := range []string{protocol.DNSCheckAction, protocol.DNSReapplyAction} {
		done := make(chan *httptest.ResponseRecorder, 1)
		go func() { done <- control(action, nil) }()
		seen := map[string]int{}
		env, err := agent.next(protocol.TypeControlAction, 3*time.Second, seen)
		if err != nil {
			t.Fatalf("%s not delivered: %v", action, err)
		}
		act, _ := protocol.DecodePayload[protocol.ControlActionPayload](env)
		if act.Action != action {
			t.Fatalf("delivered %+v", act)
		}
		if action == protocol.DNSCheckAction && len(act.Params) != 0 {
			t.Fatalf("check_dns must carry no params: %+v", act.Params)
		}
		if action == protocol.DNSReapplyAction && (len(act.Params) != 1 || act.Params["expected_version"] != strconv.FormatInt(desired, 10)) {
			t.Fatalf("reapply_dns must carry only the center's expected_version: %+v", act.Params)
		}
		agent.send(protocol.TypeControlAck, protocol.ControlAckPayload{RequestID: act.RequestID, Action: action, Success: true, Message: "accepted"})
		res := <-done
		if res.Code != 200 {
			t.Fatalf("%s = %d %s", action, res.Code, res.Body)
		}
		if seen[protocol.TypeSyncDesiredState] != 0 {
			t.Fatalf("%s must not trigger a whole-machine sync", action)
		}
	}
	after, _ := st.GetMachine(ctx, machine.ID)
	if after.DesiredVersion != desired {
		t.Fatalf("DNS actions must not bump the desired version: %d -> %d", desired, after.DesiredVersion)
	}
	if got := hub.MachineSyncStatus(machine.ID, desired); got != syncBefore {
		t.Fatalf("MachineSyncStatus changed: %+v -> %+v", syncBefore, got)
	}
	// Accepted is not verified: the view is still the last real result.
	if v := hub.MachineDNSCheck(machine.ID, desired); v.Seq != 1 {
		t.Fatalf("an ack must not create a result: %+v", v)
	}

	// An ack arriving on a replaced connection is ignored.
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- control(protocol.DNSCheckAction, nil) }()
	env, err := agent.next(protocol.TypeControlAction, 3*time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	act, _ := protocol.DecodePayload[protocol.ControlActionPayload](env)
	replacement := connectFakeDNSAgent(t, ts.URL, token, machine.ID, true, desired)
	defer replacement.ws.Close()
	agent.send(protocol.TypeControlAck, protocol.ControlAckPayload{RequestID: act.RequestID, Action: act.Action, Success: true})
	if res := <-done; res.Code == 200 {
		t.Fatalf("ack from the replaced connection must not count: %d %s", res.Code, res.Body)
	}

	// System mode machines refuse the actions.
	if err := st.UpdateMachine(ctx, func() *domain.Machine {
		m, _ := st.GetMachine(ctx, machine.ID)
		m.DNSMode = domain.DNSModeSystem
		return m
	}()); err != nil {
		t.Skipf("cannot switch DNS mode in this store: %v", err)
	}
	if r := control(protocol.DNSCheckAction, nil); r.Code != http.StatusConflict {
		t.Fatalf("system mode check_dns = %d %s", r.Code, r.Body)
	}
}

func TestMachineDNSControlRefusesSystemMode(t *testing.T) {
	ctx := context.Background()
	origTimeout := controlActionTimeout
	controlActionTimeout = 300 * time.Millisecond
	t.Cleanup(func() { controlActionTimeout = origTimeout })
	srv, st, hub, _ := newTestAPIServer(t, "/ops")
	admin, _ := bootstrapAndLogin(t, srv)
	auth := map[string]string{"Authorization": "Bearer " + admin}
	const token = "dns-system-mode-token"
	machine := &domain.Machine{Name: "dns-system", TokenHash: crypto.HashToken(token), DNSMode: domain.DNSModeSystem}
	if err := st.CreateMachine(ctx, machine); err != nil {
		t.Fatal(err)
	}
	stored, _ := st.GetMachine(ctx, machine.ID)
	desired := stored.DesiredVersion
	ts := httptest.NewServer(srv)
	defer ts.Close()
	agent := connectFakeDNSAgent(t, ts.URL, token, machine.ID, true, desired)
	defer agent.ws.Close()
	// Everything the hub checks is satisfied; only the selected mode is wrong.
	agent.send(protocol.TypeHeartbeatTelemetry, protocol.HeartbeatTelemetryPayload{AppliedVersion: desired, DNSCheck: &protocol.DNSCheckReport{
		Version: desired, Seq: 1, Kind: "check", Method: "standard", ChoiceReason: "udp_ok", UDP: "ok", TCP: "ok", Local: "ok", Passed: 2, Total: 2,
	}})
	waitForCond(t, func() bool { return hub.MachineDNSCheck(machine.ID, desired).State == "available" })

	for _, action := range []string{protocol.DNSCheckAction, protocol.DNSReapplyAction} {
		r := doReq(t, srv, http.MethodPost, "/ops/api/machines/"+machine.ID+"/control", map[string]any{"action": action}, auth)
		if r.Code != http.StatusConflict || !strings.Contains(r.Body.String(), "本机安全递归解析") {
			t.Fatalf("%s on a system-mode machine = %d %s, want 409 from the mode check", action, r.Code, r.Body)
		}
	}
	_ = agent.ws.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	for {
		_, raw, err := agent.ws.ReadMessage()
		if err != nil {
			break
		}
		if env, derr := protocol.DecodeEnvelope(raw); derr == nil && env.Type == protocol.TypeControlAction {
			t.Fatalf("no DNS action may reach a system-mode machine: %s", raw)
		}
	}
}

func waitForCond(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("condition not met in time")
}
