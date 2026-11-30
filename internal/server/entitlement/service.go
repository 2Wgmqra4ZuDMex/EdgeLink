package entitlement

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"edgelink/internal/domain"
)

const defaultHookBusBufferSize = 256

// HookBus is a bounded, non-blocking, panic-safe asynchronous domain event bus.
// Close must be called externally (never synchronously from inside a subscriber callback).
type HookBus struct {
	mu     sync.RWMutex
	closed bool
	nextID uint64
	subs   map[uint64]func(domain.Event)
	ch     chan domain.Event
	wg     sync.WaitGroup
}

// NewHookBus creates a HookBus with a bounded queue of bufferSize (defaulting to 256 if <= 0)
// and starts its background dispatcher goroutine.
func NewHookBus(bufferSize int) *HookBus {
	if bufferSize <= 0 {
		bufferSize = defaultHookBusBufferSize
	}
	b := &HookBus{
		subs: make(map[uint64]func(domain.Event)),
		ch:   make(chan domain.Event, bufferSize),
	}
	b.wg.Add(1)
	go b.run()
	return b
}

// Subscribe registers a callback for all published events and returns an idempotent unsubscribe function.
func (b *HookBus) Subscribe(fn func(domain.Event)) (unsubscribe func()) {
	if b == nil || fn == nil {
		return func() {}
	}
	b.mu.Lock()
	b.nextID++
	id := b.nextID
	b.subs[id] = fn
	b.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			b.mu.Lock()
			delete(b.subs, id)
			b.mu.Unlock()
		})
	}
}

// Publish enqueues evt without blocking. Returns false if the bus is nil, closed, or full.
func (b *HookBus) Publish(evt domain.Event) bool {
	if b == nil {
		return false
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.closed {
		return false
	}
	select {
	case b.ch <- evt:
		return true
	default:
		return false
	}
}

// Close idempotently closes the event channel and waits for all queued events to drain.
func (b *HookBus) Close() {
	if b == nil {
		return
	}
	b.mu.Lock()
	if !b.closed {
		b.closed = true
		close(b.ch)
	}
	b.mu.Unlock()
	b.wg.Wait()
}

func (b *HookBus) run() {
	defer b.wg.Done()
	for evt := range b.ch {
		b.mu.RLock()
		handlers := make([]func(domain.Event), 0, len(b.subs))
		for _, fn := range b.subs {
			handlers = append(handlers, fn)
		}
		b.mu.RUnlock()

		for _, fn := range handlers {
			safeInvoke(fn, evt)
		}
	}
}

func safeInvoke(fn func(domain.Event), evt domain.Event) {
	defer func() {
		_ = recover()
	}()
	fn(evt)
}

type grantWithPrevGroupStore interface {
	ApplyEntitlementGrantWithPrevGroupTx(ctx context.Context, req domain.GrantRequest) (*domain.EntitlementGrant, string, bool, error)
}

// Service implements domain.EntitlementService, isolating user entitlement mutations,
// affected machine version bumps, and async domain event publication.
type Service struct {
	store domain.Store
	bus   *HookBus
}

var _ domain.EntitlementService = (*Service)(nil)

// NewService constructs an EntitlementService backed by store and an optional HookBus.
func NewService(store domain.Store, bus *HookBus) *Service {
	return &Service{
		store: store,
		bus:   bus,
	}
}

// ApplyGrant applies req idempotently via Store.ApplyEntitlementGrantTx (or atomically with
// pre-transaction group capture when supported by the store).
// Only when a new grant is applied (applied == true) does it bump desired_version on
// affected machines and publish EventEntitlementApplied to HookBus.
func (s *Service) ApplyGrant(ctx context.Context, req domain.GrantRequest) (*domain.EntitlementGrant, bool, error) {
	if s == nil || s.store == nil {
		return nil, false, fmt.Errorf("%w: entitlement service store is nil", domain.ErrInvalidInput)
	}
	if req.UserID == "" || !req.SourceType.Valid() || strings.TrimSpace(req.SourceID) == "" || req.DeltaBytes < 0 || req.ExtendDays < 0 {
		return nil, false, fmt.Errorf("%w: invalid grant request", domain.ErrInvalidInput)
	}
	if req.GroupID != nil && strings.TrimSpace(*req.GroupID) == "" {
		return nil, false, fmt.Errorf("%w: group_id must not be empty when specified", domain.ErrInvalidInput)
	}

	var (
		grant      *domain.EntitlementGrant
		oldGroupID string
		applied    bool
		err        error
	)
	if atomicStore, ok := s.store.(grantWithPrevGroupStore); ok {
		grant, oldGroupID, applied, err = atomicStore.ApplyEntitlementGrantWithPrevGroupTx(ctx, req)
	} else {
		var oldUser *domain.User
		oldUser, err = s.store.GetUser(ctx, req.UserID)
		if err != nil {
			return nil, false, err
		}
		oldGroupID = oldUser.GroupID
		grant, applied, err = s.store.ApplyEntitlementGrantTx(ctx, req)
	}
	if err != nil || !applied {
		return grant, applied, err
	}

	affectedMachines, err := s.resolveAffectedMachines(ctx, oldGroupID, grant.GroupID)
	if err != nil {
		return grant, true, err
	}
	for _, machineID := range affectedMachines {
		if _, err := s.store.BumpMachineDesiredVersion(ctx, machineID); err != nil {
			return grant, true, err
		}
	}

	if s.bus != nil {
		payload := map[string]any{
			"grant_id":          grant.ID,
			"user_id":           grant.UserID,
			"source_type":       string(grant.SourceType),
			"source_id":         grant.SourceID,
			"delta_bytes":       grant.DeltaBytes,
			"extend_days":       grant.ExtendDays,
			"affected_machines": affectedMachines,
		}
		if grant.GroupID != nil {
			payload["group_id"] = *grant.GroupID
		}
		s.bus.Publish(domain.Event{
			ID:        uuid.NewString(),
			Type:      domain.EventEntitlementApplied,
			Timestamp: time.Now().UTC(),
			Payload:   payload,
		})
	}

	return grant, true, nil
}

func (s *Service) resolveAffectedMachines(ctx context.Context, oldGroupID string, newGroupID *string) ([]string, error) {
	groupIDs := make([]string, 0, 2)
	if oldGroupID != "" {
		groupIDs = append(groupIDs, oldGroupID)
	}
	if newGroupID != nil && *newGroupID != "" && *newGroupID != oldGroupID {
		groupIDs = append(groupIDs, *newGroupID)
	}

	inboundSet := make(map[string]struct{})
	for _, gid := range groupIDs {
		nodes, err := s.store.ListNodesForGroup(ctx, gid)
		if err != nil {
			return nil, err
		}
		for _, n := range nodes {
			if n.InboundID != "" {
				inboundSet[n.InboundID] = struct{}{}
			}
		}
	}
	if len(inboundSet) == 0 {
		return []string{}, nil
	}

	inbounds, err := s.store.ListInbounds(ctx)
	if err != nil {
		return nil, err
	}
	inboundToMachine := make(map[string]string, len(inbounds))
	for _, in := range inbounds {
		inboundToMachine[in.ID] = in.MachineID
	}

	machineSet := make(map[string]struct{})
	for inboundID := range inboundSet {
		if mid, ok := inboundToMachine[inboundID]; ok && mid != "" {
			machineSet[mid] = struct{}{}
		}
	}

	machineIDs := make([]string, 0, len(machineSet))
	for mid := range machineSet {
		machineIDs = append(machineIDs, mid)
	}
	sort.Strings(machineIDs)
	return machineIDs, nil
}
