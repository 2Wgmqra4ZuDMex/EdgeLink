package lifecycle

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"reflect"
	"testing"
	"time"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/protocol"
	"edgelink/internal/server/store/sqlite"
)

type autoBlacklistTestPeer struct {
	status        string
	logs          map[string][]protocol.NginxAutoBlacklistLogCount
	queries       int
	notifications int
}

func (p *autoBlacklistTestPeer) NginxAutoBlacklistStatus(string) string { return p.status }

func (p *autoBlacklistTestPeer) SendControlAction(_ context.Context, _ string, action string, params map[string]string) (*protocol.ControlAckPayload, error) {
	p.queries++
	raw, err := json.Marshal(p.logs[params["site_id"]])
	return &protocol.ControlAckPayload{Action: action, Success: true, Data: raw}, err
}

func (p *autoBlacklistTestPeer) NotifyMachine(context.Context, string) error {
	p.notifications++
	return nil
}

func TestNginxAutoBlacklistThreshold(t *testing.T) {
	counts := []protocol.NginxAutoBlacklistLogCount{
		{IP: "192.0.2.9", Requests: 9, PathClasses: 2},
		{IP: "192.0.2.10", Requests: 10, PathClasses: 2},
		{IP: "192.0.2.11", Requests: 20, PathClasses: 1},
	}
	if got := nginxAutoBlacklistCandidates(counts); !reflect.DeepEqual(got, []string{"192.0.2.10"}) {
		t.Fatalf("got %v, want only the IP with ten hits in two classes", got)
	}
}

func TestNginxAutoBlacklistSweepBatchesByMachine(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	machine := &domain.Machine{Name: "Ingress", TokenHash: "edge-one", PublicIP: "192.0.2.1"}
	other := &domain.Machine{Name: "Other edge", TokenHash: "edge-two", PublicIP: "192.0.2.2"}
	for _, edge := range []*domain.Machine{machine, other} {
		if err := st.CreateMachine(ctx, edge); err != nil {
			t.Fatal(err)
		}
	}
	sites := make([]domain.NginxConfig, 2)
	for i, name := range []string{"first", "second"} {
		site := domain.NginxConfig{ID: name, Name: name, MachineID: machine.ID, Kind: domain.NginxKindHTTPSite,
			TemplateID: "http_decoy", Enabled: true, TemplateVarsJSON: `{"security":{"access_log_enabled":true,"block_sensitive_paths":true}}`}
		if err := st.CreateNginxConfig(ctx, &site); err != nil {
			t.Fatal(err)
		}
		on := true
		allow := []string{"198.51.100.0/24"}
		if _, err := st.SetNginxAutoBlacklist(ctx, site.ID, machine.ID, site.Version, &on, &allow); err != nil {
			t.Fatal(err)
		}
		sites[i] = site
	}
	loadVersion := func() int64 {
		t.Helper()
		m, err := st.GetMachine(ctx, machine.ID)
		if err != nil {
			t.Fatal(err)
		}
		return m.DesiredVersion
	}
	check := func(site string, want []string, expiry time.Time) {
		t.Helper()
		view, err := st.ListNginxBlacklist(ctx, site)
		if err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for _, entry := range view.Entries {
			if entry.Source != "automatic" || entry.ExpiresAt == nil || !entry.ExpiresAt.Equal(expiry) {
				t.Fatalf("unexpected entry: %+v", entry)
			}
			got = append(got, entry.Address)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("site %s got %v, want %v", site, got, want)
		}
	}
	now := time.Now().UTC()
	peer := &autoBlacklistTestPeer{status: "ready", logs: make(map[string][]protocol.NginxAutoBlacklistLogCount)}
	for i, addresses := range [][]string{{"192.0.2.1", "192.0.2.2", "198.51.100.1", "203.0.113.1"}, {"203.0.113.2", "203.0.113.3", "203.0.113.4"}} {
		for _, addr := range addresses {
			peer.logs[sites[i].ID] = append(peer.logs[sites[i].ID], protocol.NginxAutoBlacklistLogCount{
				IP: addr, Requests: 10, PathClasses: 2,
			})
		}
	}
	logger := log.New(io.Discard, "", 0)
	version := loadVersion()
	sweepNginxAutoBlacklist(ctx, st, peer, logger, now)
	check(sites[0].ID, []string{"203.0.113.1"}, now.Add(time.Hour))
	check(sites[1].ID, []string{"203.0.113.2", "203.0.113.3"}, now.Add(time.Hour))
	if peer.notifications != 1 || loadVersion() != version+1 {
		t.Fatal("new entries must cause one version and one notification")
	}
	peer.logs[sites[0].ID] = nil
	peer.logs[sites[1].ID] = peer.logs[sites[1].ID][2:]
	sweepNginxAutoBlacklist(ctx, st, peer, logger, now.Add(time.Hour))
	check(sites[0].ID, []string{}, now)
	check(sites[1].ID, []string{"203.0.113.4"}, now.Add(2*time.Hour))
	if peer.notifications != 2 || loadVersion() != version+2 {
		t.Fatal("expirations and additions must share one version and one notification")
	}
	view, err := st.ListNginxBlacklist(ctx, sites[1].ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ChangeNginxBlacklist(ctx, sites[1].ID, domain.NginxBlacklistChange{
		MachineID: machine.ID, SiteVersion: &view.SiteVersion, Address: "203.0.113.4", Remove: true, Auto: true, AutoAllow: true,
	}); err != nil {
		t.Fatal(err)
	}
	sweepNginxAutoBlacklist(ctx, st, peer, logger, now.Add(time.Hour+2*time.Minute))
	check(sites[1].ID, []string{}, now)
	if peer.notifications != 2 || loadVersion() != version+3 {
		t.Fatal("an allowlisted address must not be auto-banned again")
	}
	peer.status = "upgrade_required"
	queries := peer.queries
	sweepNginxAutoBlacklist(ctx, st, peer, logger, now.Add(2*time.Hour))
	if peer.queries != queries || peer.notifications != 2 {
		t.Fatal("old edge should not receive automatic blacklist requests")
	}
}

func TestNginxAutoBlacklistSkipsRootProxyQuery(t *testing.T) {
	ctx := context.Background()
	st, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	machine := &domain.Machine{Name: "edge", TokenHash: "edge"}
	if err := st.CreateMachine(ctx, machine); err != nil {
		t.Fatal(err)
	}
	inbound := &domain.Inbound{MachineID: machine.ID, Tag: "ws", Protocol: domain.ProtocolVLESS, Listen: "127.0.0.1",
		ListenPort: 10001, TransportJSON: `{"type":"ws","path":"/"}`}
	if err := st.CreateInbound(ctx, inbound); err != nil {
		t.Fatal(err)
	}
	site := domain.NginxConfig{MachineID: machine.ID, Kind: domain.NginxKindHTTPSite, Name: "root proxy", Enabled: true,
		TemplateID: "http_proxy_transport", TemplateVarsJSON: `{"routes":[{"inbound_id":"` + inbound.ID + `"}],"security":{"access_log_enabled":true}}`}
	if err := st.CreateNginxConfig(ctx, &site); err != nil {
		t.Fatal(err)
	}
	on := true
	if _, err := st.SetNginxAutoBlacklist(ctx, site.ID, machine.ID, site.Version, &on, nil); err != nil {
		t.Fatal(err)
	}
	peer := &autoBlacklistTestPeer{status: "ready"}
	sweepNginxAutoBlacklist(ctx, st, peer, log.New(io.Discard, "", 0), time.Now())
	if peer.queries != 0 || peer.notifications != 0 {
		t.Fatalf("root proxy caused %d log queries and %d notifications", peer.queries, peer.notifications)
	}
}
