package sqlite

import (
	"context"
	"path/filepath"
	"testing"

	"edgelink/internal/domain"
)

func TestHY2LineTrafficUsesNodeAuthorizationAndRate(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "billing.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	m := &domain.Machine{Name: "billing", TokenHash: "billing-test"}
	must(st.CreateMachine(ctx, m))
	inbound := &domain.Inbound{MachineID: m.ID, Tag: "shared", ListenPort: 443, Protocol: domain.ProtocolHysteria2, TLSMode: domain.TLSModeACMECert, Enabled: true}
	legacy := &domain.Inbound{MachineID: m.ID, Tag: "legacy::hy2", ListenPort: 8443, Protocol: domain.ProtocolHysteria2, TLSMode: domain.TLSModeACMECert, Enabled: true}
	must(st.CreateInbound(ctx, inbound))
	must(st.CreateInbound(ctx, legacy))
	lineA := &domain.Node{Name: "A", InboundID: inbound.ID, ServerAddr: "127.0.0.1", ServerPort: 443, OutboundTag: "direct", Rate: 2}
	lineB := &domain.Node{Name: "B", InboundID: inbound.ID, ServerAddr: "127.0.0.1", ServerPort: 443, OutboundTag: "direct", Rate: 3}
	oldNode := &domain.Node{Name: "legacy", InboundID: legacy.ID, ServerAddr: "127.0.0.1", ServerPort: 8443, Rate: 4}
	must(st.CreateNode(ctx, lineA))
	must(st.CreateNode(ctx, lineB))
	must(st.CreateNode(ctx, oldNode))
	group, other := &domain.UserGroup{Name: "original"}, &domain.UserGroup{Name: "new"}
	must(st.CreateUserGroup(ctx, group))
	must(st.CreateUserGroup(ctx, other))
	must(st.SetGroupNodes(ctx, group.ID, []string{lineA.ID, lineB.ID, oldNode.ID}))
	user := &domain.User{Username: "subscriber", GroupID: group.ID}
	must(st.CreateUser(ctx, user))
	var windowEnd int64 = 1700000000
	check := func(reportID, scope string, want int64, rate float64, nodeID string) {
		t.Helper()
		windowEnd++
		must(st.RecordTrafficBatch(ctx, m.ID, reportID, windowEnd-1, windowEnd, []domain.TrafficUsageRecord{{UserUUID: user.UUID, InboundTag: scope, UpBytes: 10}}))
		u, err := st.GetUser(ctx, user.ID)
		must(err)
		rows, err := st.ListTrafficLogs(ctx, user.ID, 1)
		must(err)
		if u.TrafficUsedUp != want || len(rows) != 1 || rows[0].RateApplied != rate || (rows[0].NodeID == nil && nodeID != "") || (rows[0].NodeID != nil && *rows[0].NodeID != nodeID) {
			t.Fatalf("%s: traffic=%d, last log=%+v", reportID, u.TrafficUsedUp, rows)
		}
	}
	check("line-a", inbound.Tag+"::"+lineA.ID, 20, 2, lineA.ID)
	check("line-b", inbound.Tag+"::"+lineB.ID, 50, 3, lineB.ID)
	check("legacy", legacy.Tag, 90, 4, oldNode.ID)
	must(st.DeleteNode(ctx, lineA.ID))
	check("deleted", inbound.Tag+"::"+lineA.ID, 100, 1, "")
	user, err = st.GetUser(ctx, user.ID)
	must(err)
	user.GroupID = other.ID
	must(st.UpdateUser(ctx, user))
	check("changed-group", inbound.Tag+"::"+lineB.ID, 110, 1, "")
	check("wrong-inbound", legacy.Tag+"::"+lineB.ID, 120, 1, "")
}
