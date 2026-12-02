package tunnel

import (
	"context"
	"errors"
	"sort"

	"edgelink/internal/pkg/protocol"
)

// CompositeManager fans out tunnel reconciliation, telemetry collection, and shutdown
// across multiple transport-specific Manager implementations (e.g. wss_yamux + quic_mux).
type CompositeManager struct {
	managers []Manager
}

// NewCompositeManager builds a Manager backed by all non-nil transport managers.
func NewCompositeManager(managers ...Manager) *CompositeManager {
	filtered := make([]Manager, 0, len(managers))
	for _, mgr := range managers {
		if mgr != nil {
			filtered = append(filtered, mgr)
		}
	}
	return &CompositeManager{managers: filtered}
}

// Reconcile reconciles desired tunnels across all registered transport managers.
func (c *CompositeManager) Reconcile(ctx context.Context, desired []protocol.DesiredTunnel) error {
	for _, mgr := range c.managers {
		if err := mgr.Reconcile(ctx, desired); err != nil {
			return err
		}
	}
	return nil
}

// Telemetry merges runtime tunnel telemetry from all registered managers sorted by ID.
func (c *CompositeManager) Telemetry() []protocol.TunnelTelemetry {
	var out []protocol.TunnelTelemetry
	for _, mgr := range c.managers {
		out = append(out, mgr.Telemetry()...)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID < out[j].ID
	})
	return out
}

// Close shuts down every underlying tunnel manager and returns any joined errors.
func (c *CompositeManager) Close() error {
	var errs []error
	for _, mgr := range c.managers {
		if err := mgr.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
