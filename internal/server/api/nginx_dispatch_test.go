package api

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/pkg/protocol"
	"edgelink/internal/server/cluster"
	"edgelink/internal/server/compiler"
	"edgelink/web"
)

type pausedNginxDispatchStore struct {
	domain.Store
	paused, release chan struct{}
	once            sync.Once
}

func (s *pausedNginxDispatchStore) ListOutboundsByMachine(ctx context.Context, machineID string) ([]domain.Outbound, error) {
	s.once.Do(func() { close(s.paused); <-s.release })
	return s.Store.ListOutboundsByMachine(ctx, machineID)
}

func TestAPI_DeleteSiteAndInboundDuringOrdinarySync(t *testing.T) {
	ctx := context.Background()
	_, st, _, key := newTestAPIServer(t, "/ops")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const token = "delete-site-inbound-fixture"
	machine := &domain.Machine{Name: "edge", TokenHash: crypto.HashToken(token)}
	must(st.CreateMachine(ctx, machine))
	in := &domain.Inbound{MachineID: machine.ID, Tag: "dependent", Protocol: domain.ProtocolVLESS, Listen: "127.0.0.1", ListenPort: 28443,
		Enabled: true, TransportJSON: `{"type":"ws","path":"/ws"}`}
	must(st.CreateInbound(ctx, in))
	site := &domain.NginxConfig{MachineID: machine.ID, Kind: domain.NginxKindHTTPSite, Name: "site", Domains: []string{"site.invalid"}, ListenPorts: []int{80}, Enabled: true,
		TemplateID: "http_proxy_transport", TemplateVarsJSON: fmt.Sprintf(`{"routes":[{"inbound_id":%q,"path":"/ws","transport":"ws"}]}`, in.ID)}
	must(st.CreateNginxConfig(ctx, site))
	gate := &pausedNginxDispatchStore{Store: st, paused: make(chan struct{}), release: make(chan struct{})}
	hub := cluster.NewHub(gate, compiler.NewCompiler(compiler.WithDecryptKey(key)))
	defer hub.Close()
	webFS, err := web.DistFS()
	must(err)
	srv, err := NewServer(st, hub, Config{AdminPath: "/ops", MasterKey: key, WebFS: webFS})
	must(err)
	admin, _ := bootstrapAndLogin(t, srv)
	auth := map[string]string{"Authorization": "Bearer " + admin}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	ws, _, err := websocket.DefaultDialer.Dial(toWSURL(ts.URL, "/agent/ws"), nil)
	must(err)
	defer ws.Close()
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(gate.release) }) }
	defer release()
	hello, err := protocol.NewEnvelope(protocol.TypeAuthHello, machine.ID, protocol.AuthHelloPayload{MachineToken: token, AppliedVersion: machine.DesiredVersion})
	must(err)
	must(ws.WriteJSON(hello))
	read := func(want string) *protocol.Envelope {
		t.Helper()
		must(ws.SetReadDeadline(time.Now().Add(2 * time.Second)))
		_, raw, err := ws.ReadMessage()
		must(err)
		env, err := protocol.DecodeEnvelope(raw)
		must(err)
		if env.Type != want {
			t.Fatalf("expected %s, got %s", want, env.Type)
		}
		return env
	}
	read(protocol.TypeAuthWelcome)
	ordinary := make(chan error, 1)
	go func() { ordinary <- hub.NotifyMachine(ctx, machine.ID) }()
	select {
	case <-gate.paused:
	case <-time.After(2 * time.Second):
		t.Fatal("ordinary sync did not reach the pause")
	}
	deleteResource := func(path string, version int64) <-chan int {
		t.Helper()
		result := make(chan int, 1)
		go func() { result <- doReq(t, srv, http.MethodDelete, "/ops/api/"+path, nil, auth).Code }()
		for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			m, err := st.GetMachine(ctx, machine.ID)
			must(err)
			if m.DesiredVersion == version {
				return result
			}
			select {
			case status := <-result:
				t.Fatalf("delete returned %d before committing version %d", status, version)
			default:
			}
			if time.Now().After(deadline) {
				t.Fatalf("delete did not commit version %d", version)
			}
		}
	}
	deletedSite := deleteResource("nginx-configs/"+site.ID, 2)
	deletedInbound := deleteResource("inbounds/"+in.ID, 3)
	release()
	must(<-ordinary)
	for _, result := range []<-chan int{deletedSite, deletedInbound} {
		select {
		case status := <-result:
			if status != http.StatusOK {
				t.Fatalf("delete returned HTTP %d", status)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("delete did not return")
		}
	}
	var versions []int64
	for range 3 {
		payload, err := protocol.DecodePayload[protocol.SyncDesiredStatePayload](read(protocol.TypeSyncDesiredState))
		must(err)
		versions = append(versions, payload.DesiredVersion)
	}
	if !slices.Equal(versions, []int64{1, 3, 3}) {
		t.Fatalf("dispatched versions = %v, want [1 3 3] as in v0.6.4", versions)
	}
}
