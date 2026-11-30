package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestRunSSHProxy_MockTCPWSServer(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	serverDone := make(chan error, 1)

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/el-test/api/ops/sessions/sess-1/tcp-ws" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Authorization") != "Bearer ticket-123" || r.Header.Get("X-Ops-Ticket") != "ticket-123" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			serverDone <- err
			return
		}
		defer conn.Close()

		if err := conn.WriteMessage(websocket.BinaryMessage, []byte("SSH-2.0-OpenSSH_9.6\r\n")); err != nil {
			serverDone <- err
			return
		}

		mt, data, err := conn.ReadMessage()
		if err != nil {
			serverDone <- err
			return
		}
		if mt != websocket.BinaryMessage || string(data) != "SSH-2.0-Client\r\n" {
			t.Errorf("server got (%d, %q), want binary SSH-2.0-Client", mt, string(data))
		}
		if err := conn.WriteMessage(websocket.BinaryMessage, []byte("ACK:"+string(data))); err != nil {
			serverDone <- err
			return
		}

		// Wait for client EOF close frame and reply with clean close.
		_, _, _ = conn.ReadMessage()
		_ = conn.WriteControl(
			websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseNormalClosure, "done"),
			time.Now().Add(time.Second),
		)
		serverDone <- nil
	}))
	defer srv.Close()

	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe stdin: %v", err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe stdout: %v", err)
	}

	origStdin := os.Stdin
	origStdout := os.Stdout
	os.Stdin = inR
	os.Stdout = outW
	defer func() {
		os.Stdin = origStdin
		os.Stdout = origStdout
		_ = inR.Close()
		_ = inW.Close()
		_ = outR.Close()
		_ = outW.Close()
	}()

	proxyDone := make(chan struct{})
	go func() {
		defer close(proxyDone)
		runSSHProxy([]string{
			"-url", srv.URL + "/el-test/api/ops/sessions/sess-1/tcp-ws",
			"-token", "ticket-123",
			"-insecure",
		})
	}()

	banner := make([]byte, len("SSH-2.0-OpenSSH_9.6\r\n"))
	if _, err := io.ReadFull(outR, banner); err != nil {
		t.Fatalf("read banner from stdout: %v", err)
	}
	if string(banner) != "SSH-2.0-OpenSSH_9.6\r\n" {
		t.Fatalf("banner = %q, want SSH-2.0-OpenSSH_9.6\\r\\n", string(banner))
	}

	if _, err := inW.Write([]byte("SSH-2.0-Client\r\n")); err != nil {
		t.Fatalf("write client hello to stdin: %v", err)
	}

	ack := make([]byte, len("ACK:SSH-2.0-Client\r\n"))
	if _, err := io.ReadFull(outR, ack); err != nil {
		t.Fatalf("read ack from stdout: %v", err)
	}
	if string(ack) != "ACK:SSH-2.0-Client\r\n" {
		t.Fatalf("ack = %q, want ACK:SSH-2.0-Client\\r\\n", string(ack))
	}

	_ = inW.Close()

	select {
	case <-proxyDone:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for runSSHProxy to exit")
	}

	select {
	case serr := <-serverDone:
		if serr != nil {
			t.Fatalf("mock tcp-ws server error: %v", serr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for mock server completion")
	}
}

func TestRunSSHProxyWithIO_Errors(t *testing.T) {
	var stdout, stderr bytes.Buffer
	err := runSSHProxyWithIO([]string{"-token", "t"}, strings.NewReader(""), &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "-url") {
		t.Fatalf("expected -url error, got %v", err)
	}

	err = runSSHProxyWithIO([]string{"-url", "ws://127.0.0.1:1/tcp-ws"}, strings.NewReader(""), &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "-token") {
		t.Fatalf("expected -token error, got %v", err)
	}
}
