//go:build linux

package compiler

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"edgelink/internal/domain"
	"edgelink/internal/server/store/sqlite"
)

func TestNginxAutoBlacklistRealNginx(t *testing.T) {
	bin := os.Getenv("EDGELINK_TEST_NGINX")
	if bin == "" {
		t.Skip("give the path to a local Nginx executable in EDGELINK_TEST_NGINX")
	}
	ctx := context.Background()
	dir := t.TempDir()
	certServer := httptest.NewTLSServer(http.NotFoundHandler())
	cert := certServer.TLS.Certificates[0]
	certServer.Close()
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, data []byte) string {
		t.Helper()
		name = filepath.Join(dir, name)
		if err := os.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
		return name
	}
	certPaths := map[string]CertPaths{"local": {
		CertPath: write("cert.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})),
		KeyPath:  write("key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})),
	}}
	write("index.html", []byte("local decoy"))
	grpcMessage := []byte{0, 0, 0, 0, 3, 0x0a, 0x01, 'x'}
	upgrader := websocket.Upgrader{}
	mux := http.NewServeMux()
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			kind, data, err := conn.ReadMessage()
			if err != nil || conn.WriteMessage(kind, data) != nil {
				return
			}
		}
	})
	mux.HandleFunc("/rpc/Echo", func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil || r.ProtoMajor != 2 || r.Method != http.MethodPost || !bytes.Equal(data, grpcMessage) {
			http.Error(w, "unexpected gRPC request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Trailer", "Grpc-Status")
		_, _ = w.Write(data)
		w.Header().Set("Grpc-Status", "0")
	})
	backend := httptest.NewUnstartedServer(mux)
	backend.Config.Protocols = new(http.Protocols)
	backend.Config.Protocols.SetHTTP1(true)
	backend.Config.Protocols.SetUnencryptedHTTP2(true)
	backend.Start()
	defer backend.Close()

	listen, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listen.Addr().(*net.TCPAddr).Port
	_ = listen.Close()
	st, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	machine := domain.Machine{Name: "local test edge", TokenHash: "local-test-edge"}
	if err := st.CreateMachine(ctx, &machine); err != nil {
		t.Fatal(err)
	}
	certID := "local"
	// Compile against a test TLS file. Attach the fake ID after the SQLite read to
	// avoid creating an unrelated managed certificate for the fixture.
	site := domain.NginxConfig{ID: "local-site", MachineID: machine.ID, Kind: domain.NginxKindHTTPSite, Name: "Local Decoy",
		TemplateID: NginxTemplateHTTPProxyTransport, Enabled: true, Domains: []string{"example.com"}, ListenPorts: []int{port},
		TemplateVarsJSON: fmt.Sprintf(`{"listen_addr":"127.0.0.1","root_dir":%q,"routes":[{"transport":"ws","path":"/ws","backend":%q},{"transport":"grpc","path":"/rpc","backend":%q}]}`,
			dir, backend.Listener.Addr().String(), backend.Listener.Addr().String()),
	}
	if err := st.CreateNginxConfig(ctx, &site); err != nil {
		t.Fatal(err)
	}
	on := true
	if _, err := st.SetNginxAutoBlacklist(ctx, site.ID, machine.ID, site.Version, &on, nil); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if changed, err := st.SweepNginxAutoBlacklist(ctx, machine.ID, now, []domain.NginxAutoBlacklistCandidates{
		{SiteID: site.ID, SiteVersion: site.Version + 1, Addresses: []string{"127.0.0.1"}},
	}); err != nil || !changed {
		t.Fatalf("insert automatic entry: %v, changed=%v", err, changed)
	}

	mainConf := filepath.Join(dir, "nginx.conf")
	generation := 0
	render := func() {
		t.Helper()
		generation++
		current, err := st.GetNginxConfig(ctx, site.ID)
		if err != nil {
			t.Fatal(err)
		}
		current.CertificateID = &certID
		cfg, err := CompileNginx(ctx, NginxCompileInput{Machine: machine, Configs: []domain.NginxConfig{*current}, CertPaths: certPaths, AutoBlacklist: true})
		if err != nil {
			t.Fatal(err)
		}
		include := write("site.conf", []byte(cfg.Sites[0].Content))
		user := ""
		if os.Geteuid() == 0 {
			user = "user root;\n"
		}
		write("nginx.conf", []byte(user+fmt.Sprintf(`daemon off;
pid %[1]s/nginx.pid;
error_log %[1]s/error.log notice;
events {}
http {
    access_log off;
    add_header X-Test-Generation %[3]d always;
    client_body_temp_path %[1]s/body;
    proxy_temp_path %[1]s/proxy;
    fastcgi_temp_path %[1]s/fastcgi;
    uwsgi_temp_path %[1]s/uwsgi;
    scgi_temp_path %[1]s/scgi;
    include %[2]s;
}`, dir, include, generation)))
		out, err := exec.Command(bin, "-p", dir, "-c", mainConf, "-t").CombinedOutput()
		if err != nil {
			t.Fatalf("nginx -t: %v\n%s\n%s", err, out, cfg.Sites[0].Content)
		}
	}
	render()
	nginx := exec.Command(bin, "-p", dir, "-c", mainConf)
	if err := nginx.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = nginx.Process.Signal(syscall.SIGQUIT)
		_ = nginx.Wait()
		if t.Failed() {
			raw, _ := os.ReadFile(filepath.Join(dir, "error.log"))
			t.Logf("Nginx error log:\n%s", raw)
		}
	})
	address := fmt.Sprintf("127.0.0.1:%d", port)
	dialFrom := func(source string) func(context.Context, string, string) (net.Conn, error) {
		dialer := net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}}
		return func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, address)
		}
	}
	// The fixture uses a local httptest certificate, with SNI and Host held constant.
	tlsConfig := &tls.Config{InsecureSkipVerify: true, ServerName: "example.com"}
	clientFrom := func(source string) *http.Client {
		transport := &http.Transport{TLSClientConfig: tlsConfig.Clone(), ForceAttemptHTTP2: true, DisableKeepAlives: true,
			DialContext: dialFrom(source)}
		client := &http.Client{Transport: transport, Timeout: 2 * time.Second}
		t.Cleanup(client.CloseIdleConnections)
		return client
	}
	const local = "127.0.0.1"
	client := clientFrom(local)
	waitForDecoy := func(client *http.Client, want int, wantBody string) {
		t.Helper()
		var got int
		var body []byte
		var err error
		for deadline := time.Now().Add(4 * time.Second); time.Now().Before(deadline); time.Sleep(25 * time.Millisecond) {
			var res *http.Response
			res, err = client.Get("https://example.com/")
			if err == nil {
				got = res.StatusCode
				body, err = io.ReadAll(res.Body)
				res.Body.Close()
				if err == nil && res.Header.Get("X-Test-Generation") == strconv.Itoa(generation) &&
					got == want && strings.Contains(string(body), wantBody) {
					return
				}
			}
		}
		t.Errorf("decoy response=%d %q, want %d containing %q: %v", got, body, want, wantBody, err)
	}
	checkWS := func(source string, blocked bool) {
		t.Helper()
		wsTLS := tlsConfig.Clone()
		wsTLS.NextProtos = []string{"http/1.1"}
		wsDialer := websocket.Dialer{TLSClientConfig: wsTLS, HandshakeTimeout: 2 * time.Second,
			NetDialContext: dialFrom(source)}
		ws, resp, err := wsDialer.Dial("wss://example.com/ws", nil)
		if ws != nil {
			defer ws.Close()
		}
		if blocked {
			if err == nil || resp == nil || resp.StatusCode != 403 {
				t.Fatalf("manual blacklist did not block websocket: %v, %v", resp, err)
			}
			resp.Body.Close()
			return
		}
		if err != nil || resp.StatusCode != 101 {
			t.Fatalf("websocket upgrade: %v, %v", resp, err)
		}
		_ = ws.SetReadDeadline(time.Now().Add(2 * time.Second))
		for _, message := range []string{"first", "second"} {
			if err := ws.WriteMessage(websocket.TextMessage, []byte(message)); err != nil {
				t.Fatal(err)
			}
			_, echo, err := ws.ReadMessage()
			if err != nil || string(echo) != message {
				t.Fatalf("websocket echo=%q, %v", echo, err)
			}
		}
	}
	checkGRPC := func(client *http.Client, want int) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://example.com/rpc/Echo", bytes.NewReader(grpcMessage))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/grpc")
		req.Header.Set("TE", "trailers")
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != want || res.ProtoMajor != 2 {
			t.Fatalf("gRPC response=%s, %s, %q: %v", res.Status, res.Proto, data, err)
		}
		if want == 200 && (!bytes.Equal(data, grpcMessage) || !strings.EqualFold(res.Trailer.Get("Grpc-Status"), "0")) {
			t.Fatalf("gRPC echo=%q, trailers=%v", data, res.Trailer)
		}
	}
	reload := func() {
		t.Helper()
		render()
		if out, err := exec.Command(bin, "-p", dir, "-c", mainConf, "-s", "reload").CombinedOutput(); err != nil {
			t.Fatalf("nginx reload: %v\n%s", err, out)
		}
	}

	waitForDecoy(client, 403, "")
	checkWS(local, false)
	checkGRPC(client, 200)
	t.Log("automatic: decoy 403, WS 101 and two echoes, gRPC HTTP/2 echo with grpc-status 0")
	if changed, err := st.SweepNginxAutoBlacklist(ctx, machine.ID, now.Add(time.Hour), nil); err != nil || !changed {
		t.Fatalf("expire automatic entry: %v, changed=%v", err, changed)
	}
	reload()
	waitForDecoy(client, 200, "local decoy")
	t.Log("automatic expiry: decoy 200 after reload")
	if _, err := st.ChangeNginxBlacklist(ctx, site.ID, domain.NginxBlacklistChange{Address: "127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	reload()
	waitForDecoy(client, 403, "")
	checkWS(local, true)
	checkGRPC(client, 403)
	t.Log("manual: static decoy, WS and gRPC all return 403")

	useBuiltin := func(allowlist string) {
		t.Helper()
		current, err := st.GetNginxConfig(ctx, site.ID)
		if err != nil {
			t.Fatal(err)
		}
		current.TemplateVarsJSON = fmt.Sprintf(`{"listen_addr":"127.0.0.1","routes":[{"transport":"ws","path":"/ws","backend":%q},{"transport":"grpc","path":"/rpc","backend":%q}],"security":{"ip_blacklist":["127.0.0.0/31"],"ip_whitelist":%s}}`,
			backend.Listener.Addr().String(), backend.Listener.Addr().String(), allowlist)
		if err := st.UpdateNginxConfig(ctx, current); err != nil {
			t.Fatal(err)
		}
		reload()
	}
	const allowed = "127.0.0.2"
	allowedClient := clientFrom(allowed)
	useBuiltin(`[]`)
	waitForDecoy(allowedClient, 200, "Service Online")
	checkWS(local, true)
	checkGRPC(client, 403)
	waitForDecoy(client, 403, "")
	useBuiltin(`["127.0.0.0/30"]`)
	waitForDecoy(clientFrom("127.0.0.4"), 403, "")
	checkWS(local, true)
	checkGRPC(client, 403)
	waitForDecoy(client, 403, "")
	waitForDecoy(allowedClient, 200, "Service Online")
	checkWS(allowed, false)
	checkGRPC(allowedClient, 200)
	if !t.Failed() {
		t.Log("manual: builtin decoy and both transports reject deny-only and overlapping IPs; whitelist-only IP can use all three; other IPs are allowed with no whitelist")
	}
}
