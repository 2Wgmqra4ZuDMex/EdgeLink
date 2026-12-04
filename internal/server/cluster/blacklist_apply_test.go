package cluster

import (
	"context"
	"testing"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/server/compiler"
)

func TestBlacklistDeliveryFailureAndRetry(t *testing.T) {
	ctx := context.Background()
	store := openTestStore(t)
	machine := &domain.Machine{Name: "edge", TokenHash: crypto.HashToken("delivery-fixture"), DesiredVersion: 5}
	if err := store.CreateMachine(ctx, machine); err != nil {
		t.Fatal(err)
	}
	hub := NewHub(store, compiler.NewCompiler())
	defer hub.Close()
	conn := &agentConn{machineID: machine.ID, sendCh: make(chan []byte, 1), done: make(chan struct{}),
		reportedVersion: 4}
	hub.mu.Lock()
	hub.conns[machine.ID] = conn
	hub.mu.Unlock()
	defer func() {
		hub.mu.Lock()
		delete(hub.conns, machine.ID)
		hub.mu.Unlock()
	}()
	conn.sendCh <- []byte("fixture full queue")
	if err := hub.NotifyMachine(ctx, machine.ID); err == nil {
		t.Fatal("full send queue accepted another configuration")
	}
	if got := hub.MachineSyncStatus(machine.ID, 5, "").State; got != "delivery_failed" {
		t.Fatalf("full queue yielded state %q", got)
	}
	<-conn.sendCh
	if err := hub.NotifyMachine(ctx, machine.ID); err != nil {
		t.Fatal(err)
	}
	if got := hub.MachineSyncStatus(machine.ID, 5, "").State; got != "pending" {
		t.Fatalf("successful resend yielded state %q", got)
	}
}
