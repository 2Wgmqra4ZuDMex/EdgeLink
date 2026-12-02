package tunnel

import (
	"context"
	"errors"
	"sort"
	"sync"

	"edgelink/internal/pkg/protocol"
)

// PrunableManager is an optional Manager extension that stops removed or modified
// tunnels before any engine binds new local listeners during CompositeManager.Reconcile.
type PrunableManager interface {
	Manager
	Prune(ctx context.Context, desired []protocol.DesiredTunnel) error
}

// CompositeManager fans out tunnel reconciliation, telemetry collection, and shutdown
// across multiple transport-specific Manager implementations (e.g. wss_yamux + quic_mux).
type CompositeManager struct {
	managers    []Manager
	mu          sync.Mutex
	lastDesired []protocol.DesiredTunnel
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

// Reconcile stops removed/modified tunnels across all engines before starting new/updated
// ones so switching transports on the same LocalPort never fails with address-in-use.
func (c *CompositeManager) Reconcile(ctx context.Context, desired []protocol.DesiredTunnel) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	prevDesired := cloneDesiredTunnels(c.lastDesired)

	for _, mgr := range c.managers {
		if pm, ok := mgr.(PrunableManager); ok {
			if err := pm.Prune(ctx, desired); err != nil {
				c.rollbackBestEffort(ctx, prevDesired)
				return err
			}
		}
	}

	for _, mgr := range c.managers {
		if err := mgr.Reconcile(ctx, desired); err != nil {
			c.rollbackBestEffort(ctx, prevDesired)
			return err
		}
	}

	c.lastDesired = cloneDesiredTunnels(desired)
	return nil
}

func (c *CompositeManager) rollbackBestEffort(ctx context.Context, prevDesired []protocol.DesiredTunnel) {
	if ctx.Err() != nil {
		return
	}
	for _, mgr := range c.managers {
		if pm, ok := mgr.(PrunableManager); ok {
			_ = pm.Prune(ctx, prevDesired)
		}
	}
	for _, mgr := range c.managers {
		_ = mgr.Reconcile(ctx, prevDesired)
	}
}

func cloneDesiredTunnels(in []protocol.DesiredTunnel) []protocol.DesiredTunnel {
	if len(in) == 0 {
		return nil
	}
	out := make([]protocol.DesiredTunnel, len(in))
	for i, t := range in {
		cp := t
		if len(t.Protocols) > 0 {
			cp.Protocols = append([]string(nil), t.Protocols...)
		}
		if t.TLSInsecure != nil {
			v := *t.TLSInsecure
			cp.TLSInsecure = &v
		}
		out[i] = cp
	}
	return out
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
