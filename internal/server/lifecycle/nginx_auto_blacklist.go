package lifecycle

import (
	"context"
	"encoding/json"
	"log"
	"time"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/protocol"
	"edgelink/internal/server/compiler"
)

type NginxAutoBlacklistPeer interface {
	NginxAutoBlacklistStatus(machineID string) string
	SendControlAction(context.Context, string, string, map[string]string) (*protocol.ControlAckPayload, error)
	NotifyMachine(context.Context, string) error
}

func RunNginxAutoBlacklist(ctx context.Context, store domain.Store, peer NginxAutoBlacklistPeer, logger *log.Logger) {
	ticker := time.NewTicker(2 * time.Minute)
	defer ticker.Stop()
	for {
		roundCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
		sweepNginxAutoBlacklist(roundCtx, store, peer, logger, time.Now().UTC())
		cancel()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func sweepNginxAutoBlacklist(ctx context.Context, store domain.Store, peer NginxAutoBlacklistPeer, logger *log.Logger, now time.Time) {
	sites, err := store.ListNginxAutoBlacklistSites(ctx)
	if err != nil {
		logger.Printf("nginx auto blacklist: list sites: %v", err)
		return
	}
	byMachine := make(map[string][]domain.NginxConfig)
	for _, site := range sites {
		byMachine[site.MachineID] = append(byMachine[site.MachineID], site)
	}
	scanCtx, stopScan := context.WithTimeout(ctx, 60*time.Second)
	defer stopScan()
	for id, machineSites := range byMachine {
		var candidates []domain.NginxAutoBlacklistCandidates
		if peer.NginxAutoBlacklistStatus(id) == "ready" {
			for _, site := range machineSites {
				if !site.Enabled || !site.SupportsNginxAutoBlacklist() || !site.NginxAutoBlacklistLogEnabled() || scanCtx.Err() != nil {
					continue
				}
				rootProxy, err := compiler.NginxSiteHasRootProxy(scanCtx, site, store.ListInboundsByMachine)
				if err != nil || rootProxy {
					continue
				}
				queryCtx, cancel := context.WithTimeout(scanCtx, 3*time.Second)
				ack, err := peer.SendControlAction(queryCtx, id, protocol.NginxAutoBlacklistLogAction, map[string]string{
					"site_id": site.ID, "log_key": site.NginxAutoLogKey(),
				})
				cancel()
				if err != nil || ack == nil || !ack.Success || ack.Action != protocol.NginxAutoBlacklistLogAction {
					continue
				}
				var counts []protocol.NginxAutoBlacklistLogCount
				if json.Unmarshal(ack.Data, &counts) != nil {
					continue
				}
				addresses := nginxAutoBlacklistCandidates(counts)
				if len(addresses) > 0 {
					candidates = append(candidates, domain.NginxAutoBlacklistCandidates{
						SiteID: site.ID, SiteVersion: site.Version, Addresses: addresses,
					})
				}
			}
		}
		status := peer.NginxAutoBlacklistStatus(id)
		if status != "ready" {
			candidates = nil
		}
		changed, err := store.SweepNginxAutoBlacklist(ctx, id, now, candidates)
		if err != nil {
			logger.Printf("nginx auto blacklist: update machine %s: %v", id, err)
			continue
		}
		if changed && status == "ready" {
			if err := peer.NotifyMachine(ctx, id); err != nil {
				logger.Printf("nginx auto blacklist: notify machine %s: %v", id, err)
			}
		}
	}
}

func nginxAutoBlacklistCandidates(counts []protocol.NginxAutoBlacklistLogCount) []string {
	var addresses []string
	for _, count := range counts {
		if count.Requests >= 10 && count.PathClasses >= 2 {
			addresses = append(addresses, count.IP)
		}
	}
	return addresses
}
