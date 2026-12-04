package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/pkg/protocol"
	"edgelink/internal/server/cert"
	"edgelink/internal/server/cluster"
	"edgelink/internal/server/compiler"
	"edgelink/web"
	"github.com/gorilla/websocket"
)

type tlsDispatchPauseStore struct {
	domain.Store
	once            sync.Once
	paused, release chan struct{}
}

func (s *tlsDispatchPauseStore) ListOutboundsByMachine(ctx context.Context, id string) ([]domain.Outbound, error) {
	s.once.Do(func() { close(s.paused); <-s.release })
	return s.Store.ListOutboundsByMachine(ctx, id)
}

func TestAPI_ColdSyncKeepsManagedTLSCertificateAfterSiteDeletion(t *testing.T) {
	ctx := context.Background()
	_, st, _, key := newTestAPIServer(t, "/ops")
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	m := &domain.Machine{Name: "edge", TokenHash: crypto.HashToken("fixture-token")}
	check(st.CreateMachine(ctx, m))
	certSvc := cert.NewService(st, key)
	crt, err := certSvc.CreateCertificate(ctx, cert.CertificateInput{Domains: []string{"site.invalid"}, ACMEProvider: "self_signed", IssueNow: true})
	check(err)
	site := &domain.NginxConfig{MachineID: m.ID, Kind: domain.NginxKindHTTPSite, Name: "TLS site", Domains: []string{"site.invalid"}, ListenPorts: []int{443}, Enabled: true, TemplateID: "http_decoy", CertificateID: &crt.ID, TemplateVarsJSON: `{"root_dir":"/srv/decoy"}`}
	check(st.CreateNginxConfig(ctx, site))
	cp, bundle, err := certSvc.BuildMachineCerts(ctx, m.ID)
	check(err)
	if len(bundle) != 1 || cp[crt.ID].CertPath == "" {
		t.Fatal("fixture missing managed certificate")
	}
	gate := &tlsDispatchPauseStore{Store: st, paused: make(chan struct{}), release: make(chan struct{})}
	hub := cluster.NewHub(gate, compiler.NewCompiler(compiler.WithDecryptKey(key)), cluster.WithCertBundleProvider(certSvc.BuildMachineCertsForInputs))
	defer hub.Close()
	var unlock sync.Once
	release := func() { unlock.Do(func() { close(gate.release) }) }
	webFS, err := web.DistFS()
	check(err)
	srv, err := NewServer(st, hub, Config{AdminPath: "/ops", MasterKey: key, WebFS: webFS})
	check(err)
	admin, _ := bootstrapAndLogin(t, srv)
	auth := map[string]string{"Authorization": "Bearer " + admin}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	defer release()
	target, err := url.Parse(ts.URL)
	check(err)
	target.Scheme = "ws"
	target.Path = "/agent/ws"
	ws, _, err := websocket.DefaultDialer.Dial(target.String(), nil)
	check(err)
	defer ws.Close()
	hello, err := protocol.NewEnvelope(protocol.TypeAuthHello, m.ID, protocol.AuthHelloPayload{MachineToken: "fixture-token", AppliedVersion: 0})
	check(err)
	check(ws.WriteJSON(hello))
	read := func(want string) *protocol.Envelope {
		t.Helper()
		check(ws.SetReadDeadline(time.Now().Add(3 * time.Second)))
		_, raw, err := ws.ReadMessage()
		check(err)
		f, err := protocol.DecodeEnvelope(raw)
		check(err)
		if f.Type != want {
			t.Fatalf("want %s got %s", want, f.Type)
		}
		return f
	}
	welcome, err := protocol.DecodePayload[protocol.AuthWelcomePayload](read(protocol.TypeAuthWelcome))
	check(err)
	if !welcome.NeedFullSync {
		t.Fatal("edge must be cold")
	}
	select {
	case <-gate.paused:
	case <-time.After(time.Second):
		t.Fatal("initial compile was not paused")
	}
	deleted := make(chan int, 1)
	go func() {
		req := httptest.NewRequest(http.MethodDelete, "/ops/api/nginx-configs/"+site.ID, nil)
		req.Header.Set("Authorization", auth["Authorization"])
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		deleted <- rec.Code
	}()
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(time.Millisecond) {
		row, err := st.GetMachine(ctx, m.ID)
		check(err)
		if row.DesiredVersion == m.DesiredVersion+1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("site deletion did not commit")
		}
	}
	release()
	getPayload := func() protocol.SyncDesiredStatePayload {
		t.Helper()
		p, err := protocol.DecodePayload[protocol.SyncDesiredStatePayload](read(protocol.TypeSyncDesiredState))
		check(err)
		return p
	}
	old, latest := getPayload(), getPayload()
	if old.DesiredVersion != m.DesiredVersion || latest.DesiredVersion != m.DesiredVersion+1 {
		t.Fatalf("unexpected frames %d %d", old.DesiredVersion, latest.DesiredVersion)
	}
	if status := <-deleted; status != 200 {
		t.Fatalf("delete HTTP %d", status)
	}
	count := 0
	if old.Nginx != nil {
		count = len(old.Nginx.Sites)
	}
	if count != 1 || !strings.Contains(old.Nginx.Sites[0].Content, cp[crt.ID].CertPath) {
		t.Fatal("first frame did not retain its HTTPS site")
	}
	if len(old.Certs) != 1 || old.Certs[0].ID != crt.ID || old.Certs[0].PathCert != cp[crt.ID].CertPath || old.Certs[0].PathKey != cp[crt.ID].KeyPath || old.Certs[0].CertPEM == "" || old.Certs[0].KeyPEM == "" {
		t.Fatal("first frame missing the certificate and key used by its HTTPS site")
	}
	if len(latest.Certs) != 0 {
		t.Fatal("new frame retained the deleted site's certificate")
	}
	t.Logf("cold edge: first V%d frame has %d TLS site(s) and %d certificate(s); V%d has no site; site deletion returned 200", old.DesiredVersion, count, len(old.Certs), latest.DesiredVersion)
	if latest.Nginx != nil && len(latest.Nginx.Sites) > 0 {
		t.Fatal("next frame retained deleted site")
	}
}
