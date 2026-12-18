package cert

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/server/entitlement"
	"edgelink/internal/server/store/sqlite"
)

func TestSupportedDeployProviders_ListsAll10(t *testing.T) {
	providers := SupportedDeployProviders()
	wantIDs := []string{
		"edge_machine",
		"cloudflare_ssl",
		"aliyun_cdn",
		"aliyun_slb",
		"aliyun_esa",
		"tencent_cdn",
		"tencent_clb",
		"ssh",
		"webhook",
		"local_file",
	}
	if len(providers) != len(wantIDs) {
		t.Fatalf("SupportedDeployProviders() len = %d, want %d", len(providers), len(wantIDs))
	}
	seen := make(map[string]DeployProviderInfo, len(providers))
	for _, p := range providers {
		if p.ID == "" || p.Label == "" || p.Category == "" {
			t.Fatalf("incomplete provider metadata: %+v", p)
		}
		if len(p.Fields) == 0 {
			t.Fatalf("provider %s has no fields", p.ID)
		}
		for _, f := range p.Fields {
			if f.Key == "" || f.Label == "" || f.Type == "" || (f.Target != "top_level" && f.Target != "config") {
				t.Fatalf("invalid field metadata in provider %s: %+v", p.ID, f)
			}
		}
		seen[p.ID] = p
	}
	for _, id := range wantIDs {
		if _, ok := seen[id]; !ok {
			t.Fatalf("missing provider ID %q in SupportedDeployProviders()", id)
		}
	}
}

func verifyAliRPCPostForm(vals url.Values, secret string) bool {
	sig := vals.Get("Signature")
	if sig == "" {
		return false
	}
	keys := make([]string, 0, len(vals))
	for k := range vals {
		if k == "Signature" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var canonical strings.Builder
	for i, k := range keys {
		if i > 0 {
			canonical.WriteByte('&')
		}
		canonical.WriteString(aliPercentEncode(k))
		canonical.WriteByte('=')
		canonical.WriteString(aliPercentEncode(vals.Get(k)))
	}
	stringToSign := "POST&%2F&" + aliPercentEncode(canonical.String())
	mac := hmac.New(sha1.New, []byte(secret+"&"))
	_, _ = mac.Write([]byte(stringToSign))
	expected := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	return sig == expected
}

func verifyTencentTC3Signature(r *http.Request, body []byte, secretKey string) bool {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "TC3-HMAC-SHA256 ") {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(auth, "TC3-HMAC-SHA256 "), ", ")
	kv := map[string]string{}
	for _, part := range parts {
		if idx := strings.IndexByte(part, '='); idx > 0 {
			kv[strings.TrimSpace(part[:idx])] = strings.TrimSpace(part[idx+1:])
		}
	}
	credParts := strings.Split(kv["Credential"], "/")
	if len(credParts) != 4 {
		return false
	}
	date, service := credParts[1], credParts[2]
	ts := r.Header.Get("X-TC-Timestamp")
	action := strings.ToLower(r.Header.Get("X-TC-Action"))
	host := r.Host
	if h := r.Header.Get("Host"); h != "" {
		host = h
	}
	canonicalHeaders := "content-type:application/json; charset=utf-8\nhost:" + host + "\nx-tc-action:" + action + "\n"
	signedHeaders := "content-type;host;x-tc-action"
	canonicalRequest := "POST\n/\n\n" + canonicalHeaders + "\n" + signedHeaders + "\n" + sha256HexBytes(body)
	scope := date + "/" + service + "/tc3_request"
	stringToSign := "TC3-HMAC-SHA256\n" + ts + "\n" + scope + "\n" + sha256HexBytes([]byte(canonicalRequest))
	secretDate := hmacSHA256Bytes([]byte("TC3"+secretKey), []byte(date))
	secretService := hmacSHA256Bytes(secretDate, []byte(service))
	secretSigning := hmacSHA256Bytes(secretService, []byte("tc3_request"))
	expectedSig := hex.EncodeToString(hmacSHA256Bytes(secretSigning, []byte(stringToSign)))
	return hmac.Equal([]byte(kv["Signature"]), []byte(expectedSig))
}

type mockSSHExecServer struct {
	addr        string
	fingerprint string
	mu          sync.Mutex
	commands    []string
	files       map[string]string
	closeFn     func()
}

func startMockSSHServer(t *testing.T, expectedUser, expectedPassword string, expectedPubKey ssh.PublicKey) *mockSSHExecServer {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate host key: %v", err)
	}
	hostSigner, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatalf("host signer: %v", err)
	}

	srv := &mockSSHExecServer{
		fingerprint: ssh.FingerprintSHA256(hostSigner.PublicKey()),
		files:       make(map[string]string),
	}

	cfg := &ssh.ServerConfig{
		PasswordCallback: func(conn ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if conn.User() == expectedUser && expectedPassword != "" && string(pass) == expectedPassword {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("invalid password")
		},
		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if conn.User() == expectedUser && expectedPubKey != nil && bytes.Equal(key.Marshal(), expectedPubKey.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("invalid public key")
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen ssh mock: %v", err)
	}
	srv.addr = ln.Addr().String()
	srv.closeFn = func() { _ = ln.Close() }
	t.Cleanup(srv.closeFn)

	go func() {
		for {
			rawConn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for newChan := range chans {
					if newChan.ChannelType() != "session" {
						_ = newChan.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					ch, chReqs, err := newChan.Accept()
					if err != nil {
						continue
					}
					go func(channel ssh.Channel, requests <-chan *ssh.Request) {
						defer channel.Close()
						for req := range requests {
							if req.Type != "exec" {
								if req.WantReply {
									_ = req.Reply(false, nil)
								}
								continue
							}
							if len(req.Payload) < 4 {
								if req.WantReply {
									_ = req.Reply(false, nil)
								}
								continue
							}
							cmdLen := binary.BigEndian.Uint32(req.Payload[:4])
							cmd := string(req.Payload[4 : 4+cmdLen])
							if req.WantReply {
								_ = req.Reply(true, nil)
							}
							var stdinBuf bytes.Buffer
							if strings.Contains(cmd, "cat >") {
								_, _ = io.Copy(&stdinBuf, channel)
							}
							srv.mu.Lock()
							srv.commands = append(srv.commands, cmd)
							if stdinBuf.Len() > 0 {
								srv.files[cmd] = stdinBuf.String()
							}
							srv.mu.Unlock()

							var exitStatus [4]byte
							_, _ = channel.SendRequest("exit-status", false, exitStatus[:])
							_ = channel.CloseWrite()
							return
						}
					}(ch, chReqs)
				}
			}(rawConn)
		}
	}()

	return srv
}

func TestExternalDeployers_CloudSigningSSHHostKeyAndWebhookHMAC(t *testing.T) {
	ctx := context.Background()
	certPair, err := GenerateSelfSigned([]string{"edge.example.com", "*.edge.example.com"}, 90)
	if err != nil {
		t.Fatalf("GenerateSelfSigned: %v", err)
	}
	certPEM := []byte(certPair.CertPEM)
	keyPEM := []byte(certPair.KeyPEM)

	// 1. Cloudflare SSL (POST create + PATCH update + auto zone_id lookup).
	t.Run("cloudflare_ssl", func(t *testing.T) {
		var mu sync.Mutex
		var calls []string
		existingCerts := []map[string]any{}

		cfSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer cf-secret-token" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			calls = append(calls, r.Method+" "+r.URL.Path)

			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/zones":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success":     true,
					"result":      []map[string]any{{"id": "zone-auto-1", "name": r.URL.Query().Get("name")}},
					"result_info": map[string]int{"page": 1, "count": 1, "total_pages": 1, "total_count": 1},
				})
			case r.Method == http.MethodGet && r.URL.Path == "/zones/zone-auto-1/custom_certificates":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"success": true,
					"result":  existingCerts,
				})
			case r.Method == http.MethodPost && r.URL.Path == "/zones/zone-auto-1/custom_certificates":
				var body map[string]any
				_ = json.NewDecoder(r.Body).Decode(&body)
				if body["certificate"] != certPair.CertPEM || body["private_key"] != certPair.KeyPEM || body["bundle_method"] != "ubiquitous" {
					t.Errorf("unexpected cloudflare POST body: %+v", body)
				}
				existingCerts = append(existingCerts, map[string]any{
					"id":    "cf-custom-123",
					"hosts": []string{"edge.example.com"},
				})
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{"id": "cf-custom-123"}})
			case r.Method == http.MethodPatch && r.URL.Path == "/zones/zone-auto-1/custom_certificates/cf-custom-123":
				_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": map[string]any{"id": "cf-custom-123"}})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer cfSrv.Close()

		d := &CloudflareSSLDeployer{}
		meta := domain.DeployMeta{
			CertificateID: "cert-cf-1",
			Domains:       []string{"edge.example.com"},
			Config: map[string]any{
				"api_token":    "cf-secret-token",
				"api_base_url": cfSrv.URL,
			},
		}
		if err := d.Deploy(ctx, certPEM, keyPEM, meta); err != nil {
			t.Fatalf("CloudflareSSLDeployer POST create: %v", err)
		}
		if err := d.Deploy(ctx, certPEM, keyPEM, meta); err != nil {
			t.Fatalf("CloudflareSSLDeployer PATCH update: %v", err)
		}
		wantCalls := []string{
			"GET /zones",
			"GET /zones/zone-auto-1/custom_certificates",
			"POST /zones/zone-auto-1/custom_certificates",
			"GET /zones",
			"GET /zones/zone-auto-1/custom_certificates",
			"PATCH /zones/zone-auto-1/custom_certificates/cf-custom-123",
		}
		if strings.Join(calls, "|") != strings.Join(wantCalls, "|") {
			t.Fatalf("cf calls = %v, want %v", calls, wantCalls)
		}
	})

	// 2. Aliyun CDN, SLB, ESA (HMAC-SHA1 RPC POST form-urlencoded).
	t.Run("aliyun_deployers", func(t *testing.T) {
		var mu sync.Mutex
		var actions []string

		aliSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				w.WriteHeader(http.StatusMethodNotAllowed)
				return
			}
			rawBody, _ := io.ReadAll(r.Body)
			vals, err := url.ParseQuery(string(rawBody))
			if err != nil || !verifyAliRPCPostForm(vals, "ali-secret") {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"Code":"SignatureDoesNotMatch","Message":"bad sig"}`))
				return
			}
			action := vals.Get("Action")
			mu.Lock()
			actions = append(actions, action+":"+vals.Get("Version"))
			mu.Unlock()
			switch action {
			case "SetCdnDomainSSLCertificate":
				if vals.Get("DomainName") != "cdn.example.com" || vals.Get("SSLPub") != certPair.CertPEM || vals.Get("SSLPri") != certPair.KeyPEM {
					t.Errorf("unexpected aliyun_cdn payload: %v", vals)
				}
				_, _ = w.Write([]byte(`{"RequestId":"req-1"}`))
			case "UploadServerCertificate":
				if vals.Get("ServerCertificate") != certPair.CertPEM || vals.Get("PrivateKey") != certPair.KeyPEM {
					t.Errorf("unexpected UploadServerCertificate payload")
				}
				_, _ = w.Write([]byte(`{"ServerCertificateId":"slb-cert-99"}`))
			case "SetLoadBalancerHTTPSListenerAttribute":
				if vals.Get("ServerCertificateId") != "slb-cert-99" || vals.Get("ListenerPort") != "443" {
					t.Errorf("unexpected SetLoadBalancerHTTPSListenerAttribute payload: %v", vals)
				}
				_, _ = w.Write([]byte(`{"RequestId":"req-2"}`))
			case "SetCertificate":
				if vals.Get("SiteId") != "site-42" || vals.Get("Certificate") != certPair.CertPEM || vals.Get("PrivateKey") != certPair.KeyPEM {
					t.Errorf("unexpected aliyun_esa payload: %v", vals)
				}
				_, _ = w.Write([]byte(`{"Id":"esa-cert-1"}`))
			default:
				w.WriteHeader(http.StatusBadRequest)
			}
		}))
		defer aliSrv.Close()

		if err := (&AliyunCDNDeployer{}).Deploy(ctx, certPEM, keyPEM, domain.DeployMeta{
			CertificateID: "cert-ali-1",
			Config: map[string]any{
				"access_key_id":     "ali-ak",
				"access_key_secret": "ali-secret",
				"domain":            "cdn.example.com",
				"api_base_url":      aliSrv.URL,
			},
		}); err != nil {
			t.Fatalf("AliyunCDNDeployer: %v", err)
		}

		if err := (&AliyunSLBDeployer{}).Deploy(ctx, certPEM, keyPEM, domain.DeployMeta{
			CertificateID: "cert-ali-2",
			Config: map[string]any{
				"access_key_id":     "ali-ak",
				"access_key_secret": "ali-secret",
				"region_id":         "cn-hangzhou",
				"load_balancer_id":  "lb-123",
				"listener_port":     443,
				"api_base_url":      aliSrv.URL,
			},
		}); err != nil {
			t.Fatalf("AliyunSLBDeployer: %v", err)
		}

		if err := (&AliyunESADeployer{}).Deploy(ctx, certPEM, keyPEM, domain.DeployMeta{
			CertificateID: "cert-ali-3",
			Config: map[string]any{
				"access_key_id":     "ali-ak",
				"access_key_secret": "ali-secret",
				"site_id":           "site-42",
				"api_base_url":      aliSrv.URL,
			},
		}); err != nil {
			t.Fatalf("AliyunESADeployer: %v", err)
		}

		want := []string{
			"SetCdnDomainSSLCertificate:2018-05-10",
			"UploadServerCertificate:2014-05-15",
			"SetLoadBalancerHTTPSListenerAttribute:2014-05-15",
			"SetCertificate:2024-09-10",
		}
		if strings.Join(actions, "|") != strings.Join(want, "|") {
			t.Fatalf("aliyun actions = %v, want %v", actions, want)
		}
	})

	// 3. Tencent CDN & CLB (TC3-HMAC-SHA256).
	t.Run("tencent_deployers", func(t *testing.T) {
		var mu sync.Mutex
		var actions []string

		tcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rawBody, _ := io.ReadAll(r.Body)
			if !verifyTencentTC3Signature(r, rawBody, "tc-secret-key") {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"Response":{"Error":{"Code":"AuthFailure.SignatureFailure","Message":"bad tc3 sig"}}}`))
				return
			}
			action := r.Header.Get("X-TC-Action")
			mu.Lock()
			actions = append(actions, action+":"+r.Header.Get("X-TC-Region"))
			mu.Unlock()
			var body map[string]any
			_ = json.Unmarshal(rawBody, &body)
			switch action {
			case "UploadCertificate":
				if body["CertificatePublicKey"] != certPair.CertPEM || body["CertificatePrivateKey"] != certPair.KeyPEM {
					t.Errorf("unexpected UploadCertificate body")
				}
				_, _ = w.Write([]byte(`{"Response":{"CertificateId":"tc-cert-777"}}`))
			case "UpdateDomainConfig":
				httpsCfg, _ := body["Https"].(map[string]any)
				certInfo, _ := httpsCfg["CertInfo"].(map[string]any)
				if body["Domain"] != "tc.example.com" || certInfo["CertId"] != "tc-cert-777" {
					t.Errorf("unexpected UpdateDomainConfig body: %+v", body)
				}
				_, _ = w.Write([]byte(`{"Response":{"RequestId":"tc-req-1"}}`))
			case "ModifyListener":
				certObj, _ := body["Certificate"].(map[string]any)
				if body["LoadBalancerId"] != "lb-tc-1" || body["ListenerId"] != "lbl-tc-1" || certObj["CertId"] != "tc-cert-777" {
					t.Errorf("unexpected ModifyListener body: %+v", body)
				}
				_, _ = w.Write([]byte(`{"Response":{"RequestId":"tc-req-2"}}`))
			default:
				w.WriteHeader(http.StatusBadRequest)
			}
		}))
		defer tcSrv.Close()

		if err := (&TencentCDNDeployer{}).Deploy(ctx, certPEM, keyPEM, domain.DeployMeta{
			CertificateID: "cert-tc-1",
			Config: map[string]any{
				"secret_id":    "tc-sid",
				"secret_key":   "tc-secret-key",
				"domain":       "tc.example.com",
				"api_base_url": tcSrv.URL,
			},
		}); err != nil {
			t.Fatalf("TencentCDNDeployer: %v", err)
		}

		if err := (&TencentCLBDeployer{}).Deploy(ctx, certPEM, keyPEM, domain.DeployMeta{
			CertificateID: "cert-tc-2",
			Config: map[string]any{
				"secret_id":        "tc-sid",
				"secret_key":       "tc-secret-key",
				"region":           "ap-guangzhou",
				"load_balancer_id": "lb-tc-1",
				"listener_id":      "lbl-tc-1",
				"api_base_url":     tcSrv.URL,
			},
		}); err != nil {
			t.Fatalf("TencentCLBDeployer: %v", err)
		}

		want := []string{
			"UploadCertificate:",
			"UpdateDomainConfig:",
			"UploadCertificate:ap-guangzhou",
			"ModifyListener:ap-guangzhou",
		}
		if strings.Join(actions, "|") != strings.Join(want, "|") {
			t.Fatalf("tencent actions = %v, want %v", actions, want)
		}
	})

	// 4. Enhanced Webhook (HMAC-SHA256, custom headers, timeout_sec validation).
	t.Run("webhook_hmac", func(t *testing.T) {
		var gotSig, gotCustomHeader, gotAuth string
		var gotBody []byte

		hookSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotSig = r.Header.Get("X-EdgeLink-Signature")
			gotCustomHeader = r.Header.Get("X-Deploy-Env")
			gotAuth = r.Header.Get("Authorization")
			gotBody, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusOK)
		}))
		defer hookSrv.Close()

		wDep := &WebhookDeployer{}
		if err := wDep.Validate(ctx, map[string]any{
			"url":         hookSrv.URL,
			"timeout_sec": 2,
		}); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("expected timeout_sec=2 ErrInvalidInput, got %v", err)
		}
		if err := wDep.Validate(ctx, map[string]any{
			"url":     hookSrv.URL,
			"headers": map[string]any{"X-Bad": "line1\nline2"},
		}); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("expected CRLF header ErrInvalidInput, got %v", err)
		}

		err := wDep.Deploy(ctx, certPEM, keyPEM, domain.DeployMeta{
			CertificateID: "cert-wh-1",
			Domains:       []string{"edge.example.com"},
			Config: map[string]any{
				"url":          hookSrv.URL,
				"bearer_token": "wh-bearer",
				"hmac_secret":  "wh-hmac-secret",
				"timeout_sec":  10,
				"headers":      map[string]any{"X-Deploy-Env": "staging"},
			},
		})
		if err != nil {
			t.Fatalf("WebhookDeployer.Deploy: %v", err)
		}
		if gotAuth != "Bearer wh-bearer" || gotCustomHeader != "staging" {
			t.Fatalf("unexpected webhook headers: auth=%q custom=%q", gotAuth, gotCustomHeader)
		}
		mac := hmac.New(sha256.New, []byte("wh-hmac-secret"))
		_, _ = mac.Write(gotBody)
		wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if gotSig != wantSig {
			t.Fatalf("X-EdgeLink-Signature = %q, want %q", gotSig, wantSig)
		}
	})

	// 5. SSHDeployer (host key pinning, path validation, atomic upload, post_command).
	t.Run("ssh_deployer", func(t *testing.T) {
		_, userPriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatalf("generate user key: %v", err)
		}
		userSigner, err := ssh.NewSignerFromKey(userPriv)
		if err != nil {
			t.Fatalf("user signer: %v", err)
		}
		mockSSH := startMockSSHServer(t, "deploy", "s3cr3t", userSigner.PublicKey())
		host, port, _ := net.SplitHostPort(mockSSH.addr)

		d := &SSHDeployer{}
		// Path traversal & shell injection rejected.
		for _, badPath := range []string{
			"relative/cert.pem",
			"/etc/../etc/passwd",
			"/etc/ssl/a;rm -rf /",
			"/etc/ssl/dir/",
		} {
			err := d.Validate(ctx, map[string]any{
				"host":                 host,
				"port":                 port,
				"username":             "deploy",
				"password":             "s3cr3t",
				"host_key_fingerprint": mockSSH.fingerprint,
				"target_path_cert":     badPath,
				"target_path_key":      "/etc/ssl/privkey.pem",
			})
			if !errors.Is(err, domain.ErrInvalidInput) {
				t.Fatalf("expected ErrInvalidInput for bad path %q, got %v", badPath, err)
			}
		}

		// Missing host_key_fingerprint without insecure_skip_host_key rejected.
		if err := d.Validate(ctx, map[string]any{
			"host":             host,
			"port":             port,
			"username":         "deploy",
			"password":         "s3cr3t",
			"target_path_cert": "/etc/ssl/fullchain.pem",
			"target_path_key":  "/etc/ssl/privkey.pem",
		}); !errors.Is(err, domain.ErrInvalidInput) {
			t.Fatalf("expected ErrInvalidInput without host_key_fingerprint, got %v", err)
		}

		// Mismatched host_key_fingerprint fails handshake with 0 remote commands.
		err = d.Deploy(ctx, certPEM, keyPEM, domain.DeployMeta{
			TargetPathCert: "/etc/ssl/fullchain.pem",
			TargetPathKey:  "/etc/ssl/privkey.pem",
			Config: map[string]any{
				"host":                 host,
				"port":                 port,
				"username":             "deploy",
				"password":             "s3cr3t",
				"host_key_fingerprint": "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
				"post_command":         "nginx -t && systemctl reload nginx",
			},
		})
		if err == nil || !strings.Contains(err.Error(), "fingerprint") {
			t.Fatalf("expected host key mismatch error, got %v", err)
		}
		mockSSH.mu.Lock()
		cmdCountAfterBadFP := len(mockSSH.commands)
		mockSSH.mu.Unlock()
		if cmdCountAfterBadFP != 0 {
			t.Fatalf("expected 0 remote commands on host key mismatch, got %d", cmdCountAfterBadFP)
		}

		// Valid pinned host_key_fingerprint succeeds and uploads both files atomically + post_command.
		err = d.Deploy(ctx, certPEM, keyPEM, domain.DeployMeta{
			TargetPathCert: "/etc/nginx/certs/site.pem",
			TargetPathKey:  "/etc/nginx/certs/site.key",
			Config: map[string]any{
				"host":                 host,
				"port":                 port,
				"username":             "deploy",
				"password":             "s3cr3t",
				"host_key_fingerprint": mockSSH.fingerprint,
				"post_command":         "nginx -t && systemctl reload nginx",
			},
		})
		if err != nil {
			t.Fatalf("SSHDeployer pinned Deploy failed: %v", err)
		}

		mockSSH.mu.Lock()
		cmds := append([]string(nil), mockSSH.commands...)
		files := make(map[string]string, len(mockSSH.files))
		for k, v := range mockSSH.files {
			files[k] = v
		}
		mockSSH.mu.Unlock()

		if len(cmds) != 3 {
			t.Fatalf("expected 3 SSH commands (cert, key, post_command), got %d: %v", len(cmds), cmds)
		}
		if !strings.Contains(cmds[0], "chmod 0644") || !strings.Contains(cmds[0], "/etc/nginx/certs/site.pem") || files[cmds[0]] != certPair.CertPEM {
			t.Fatalf("unexpected cert upload cmd/content: %q", cmds[0])
		}
		if !strings.Contains(cmds[1], "chmod 0600") || !strings.Contains(cmds[1], "/etc/nginx/certs/site.key") || files[cmds[1]] != certPair.KeyPEM {
			t.Fatalf("unexpected key upload cmd/content: %q", cmds[1])
		}
		if cmds[2] != "nginx -t && systemctl reload nginx" {
			t.Fatalf("unexpected post_command: %q", cmds[2])
		}

		// Explicit insecure_skip_host_key: true succeeds without fingerprint.
		err = d.Deploy(ctx, certPEM, keyPEM, domain.DeployMeta{
			TargetPathCert: "/etc/nginx/certs/site2.pem",
			TargetPathKey:  "/etc/nginx/certs/site2.key",
			Config: map[string]any{
				"host":                   host,
				"port":                   port,
				"username":               "deploy",
				"password":               "s3cr3t",
				"insecure_skip_host_key": true,
			},
		})
		if err != nil {
			t.Fatalf("SSHDeployer insecure_skip_host_key Deploy failed: %v", err)
		}
	})

	// 6. Simultaneous DistributeCertificate across edge_machine + webhook + failing cloudflare_ssl.
	t.Run("distribute_multi_target_isolation", func(t *testing.T) {
		st, err := sqlite.Open(filepath.Join(t.TempDir(), "dist.db"))
		if err != nil {
			t.Fatalf("sqlite.Open: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })
		masterKey, _ := crypto.DeriveKey("dist-test-key")
		bus := entitlement.NewHookBus(16)
		defer bus.Close()

		var events []domain.Event
		var evMu sync.Mutex
		bus.Subscribe(func(e domain.Event) {
			evMu.Lock()
			events = append(events, e)
			evMu.Unlock()
		})

		var notified atomic.Int32
		svc := NewService(st, masterKey, WithHookBus(bus), WithNotifier(func(_ context.Context, _ string) error {
			notified.Add(1)
			return nil
		}))

		m := &domain.Machine{Name: "edge-1", Region: "SG", TokenHash: "h-dist"}
		if err := st.CreateMachine(ctx, m); err != nil {
			t.Fatalf("CreateMachine: %v", err)
		}
		c, err := svc.CreateCertificate(ctx, CertificateInput{
			Domains:      []string{"multi.example.com"},
			ACMEProvider: "self_signed",
			IssueNow:     true,
		})
		if err != nil {
			t.Fatalf("CreateCertificate: %v", err)
		}

		var whCalls atomic.Int32
		whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			whCalls.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		defer whSrv.Close()

		failCFSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"success":false,"errors":[{"message":"forbidden"}]}`))
		}))
		defer failCFSrv.Close()

		if err := svc.CreateDeployment(ctx, &domain.CertDeployment{
			CertificateID:   c.ID,
			DeployerType:    "edge_machine",
			TargetMachineID: &m.ID,
		}); err != nil {
			t.Fatalf("CreateDeployment edge_machine: %v", err)
		}
		whCfg, _ := json.Marshal(map[string]any{"url": whSrv.URL})
		if err := svc.CreateDeployment(ctx, &domain.CertDeployment{
			CertificateID: c.ID,
			DeployerType:  "webhook",
			ConfigJSON:    string(whCfg),
		}); err != nil {
			t.Fatalf("CreateDeployment webhook: %v", err)
		}
		cfCfg, _ := json.Marshal(map[string]any{
			"api_token":    "bad-tok",
			"zone_id":      "z1",
			"api_base_url": failCFSrv.URL,
		})
		if err := svc.CreateDeployment(ctx, &domain.CertDeployment{
			CertificateID: c.ID,
			DeployerType:  "cloudflare_ssl",
			ConfigJSON:    string(cfCfg),
		}); err != nil {
			t.Fatalf("CreateDeployment cloudflare_ssl: %v", err)
		}

		distErr := svc.DistributeCertificate(ctx, c.ID)
		if distErr == nil {
			t.Fatalf("expected DistributeCertificate error from failing cloudflare_ssl target")
		}
		if notified.Load() != 1 || whCalls.Load() != 1 {
			t.Fatalf("expected edge_machine (1) and webhook (1) to still execute, got edge=%d wh=%d", notified.Load(), whCalls.Load())
		}

		deps, err := st.ListCertDeployments(ctx, c.ID)
		if err != nil {
			t.Fatalf("ListCertDeployments: %v", err)
		}
		statusByType := map[string]domain.CertDeployment{}
		for _, dep := range deps {
			statusByType[dep.DeployerType] = dep
		}
		if statusByType["edge_machine"].Status != "deployed" {
			t.Fatalf("edge_machine status = %q, want deployed", statusByType["edge_machine"].Status)
		}
		if statusByType["webhook"].Status != "deployed" {
			t.Fatalf("webhook status = %q, want deployed", statusByType["webhook"].Status)
		}
		if statusByType["cloudflare_ssl"].Status != "error" || statusByType["cloudflare_ssl"].LastError == "" {
			t.Fatalf("cloudflare_ssl should record error status, got %+v", statusByType["cloudflare_ssl"])
		}

		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			evMu.Lock()
			n := len(events)
			evMu.Unlock()
			if n >= 1 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		evMu.Lock()
		defer evMu.Unlock()
		if len(events) != 1 || events[0].Type != domain.EventCertRenewFailed {
			t.Fatalf("expected 1 EventCertRenewFailed event, got %+v", events)
		}
	})
}
