package domain

import (
	"testing"
	"time"
)

func TestUserIsActive(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	future := now.Add(24 * time.Hour)
	past := now.Add(-1 * time.Second)

	activeUnlimited := User{
		ID:                "u1",
		TrafficLimitBytes: 0,
		TrafficUsedUp:     1000,
		TrafficUsedDown:   2000,
		ExpiredAt:         nil,
		Banned:            false,
	}
	if !activeUnlimited.IsActive(now) {
		t.Fatal("expected unlimited non-banned user with nil expiry to be active")
	}

	banned := activeUnlimited
	banned.Banned = true
	if banned.IsActive(now) {
		t.Fatal("expected banned user to be inactive")
	}

	expiredPast := activeUnlimited
	expiredPast.ExpiredAt = &past
	if expiredPast.IsActive(now) {
		t.Fatal("expected expired user to be inactive")
	}

	expiredExact := activeUnlimited
	expiredExact.ExpiredAt = &now
	if expiredExact.IsActive(now) {
		t.Fatal("expected user at exact expiry instant to be inactive")
	}

	activeFuture := activeUnlimited
	activeFuture.ExpiredAt = &future
	if !activeFuture.IsActive(now) {
		t.Fatal("expected user with future expiry to be active")
	}

	atQuota := User{
		ID:                "u2",
		TrafficLimitBytes: 1000,
		TrafficUsedUp:     400,
		TrafficUsedDown:   600,
	}
	if atQuota.IsActive(now) {
		t.Fatal("expected user at exact quota limit to be inactive")
	}

	underQuota := User{
		ID:                "u3",
		TrafficLimitBytes: 1000,
		TrafficUsedUp:     400,
		TrafficUsedDown:   599,
	}
	if !underQuota.IsActive(now) {
		t.Fatal("expected user under quota limit to be active")
	}
}

func TestEnumValidators(t *testing.T) {
	if !NetworkModePublic.Valid() || !NetworkModeNatReverse.Valid() || NetworkMode("invalid").Valid() {
		t.Fatal("unexpected NetworkMode.Valid() result")
	}
	if !Edge443ModeNginxStreamSNI.Valid() || !Edge443ModeSingboxDirect.Valid() || Edge443Mode("other").Valid() {
		t.Fatal("unexpected Edge443Mode.Valid() result")
	}
	if !DNSModeSystem.Valid() || !DNSModeUnboundLocal.Valid() || !DNSModeKnotLocal.Valid() || DNSMode("bad").Valid() {
		t.Fatal("unexpected DNSMode.Valid() result")
	}
	if !ProtocolVLESS.Valid() || !ProtocolHysteria2.Valid() || !ProtocolTrojan.Valid() || InboundProtocol("vmess").Valid() {
		t.Fatal("unexpected InboundProtocol.Valid() result")
	}
	if !TLSModeNone.Valid() || !TLSModeACMECert.Valid() || !TLSModeReality.Valid() || TLSMode("ssl").Valid() {
		t.Fatal("unexpected TLSMode.Valid() result")
	}
	if !TunnelTransportWireGuard.Valid() || !TunnelTransportWSSYamux.Valid() || !TunnelTransportQUICMux.Valid() || TunnelTransport("kcp").Valid() {
		t.Fatal("unexpected TunnelTransport.Valid() result")
	}
	if !NetTuneProfileOff.Valid() || !NetTuneProfileBBRFQ.Valid() || !NetTuneProfileBBRCake.Valid() || NetTuneProfile("other").Valid() || NetTuneProfile("").Valid() {
		t.Fatal("unexpected NetTuneProfile.Valid() result")
	}
	if !TunnelProtocolAuto.Valid() || !TunnelProtocolTCP.Valid() || !TunnelProtocolUDP.Valid() || !TunnelProtocolTCPUDP.Valid() || TunnelProtocolMode("quic").Valid() || TunnelProtocolMode("").Valid() {
		t.Fatal("unexpected TunnelProtocolMode.Valid() result")
	}
	if !GrantSourceOrder.Valid() || !GrantSourceManual.Valid() || !GrantSourceGiftcard.Valid() || GrantSourceType("promo").Valid() {
		t.Fatal("unexpected GrantSourceType.Valid() result")
	}
	if !IsValidNginxKind(NginxKindHTTPSite) || !IsValidNginxKind(NginxKindStreamSNI) || !IsValidNginxKind(NginxKindSnippet) || IsValidNginxKind("invalid") || IsValidNginxKind("") {
		t.Fatal("unexpected IsValidNginxKind() result")
	}
	if !ResetStrategyNone.Valid() || !ResetStrategyMonthly.Valid() || !ResetStrategyFixedDay.Valid() || ResetStrategy("weekly").Valid() {
		t.Fatal("unexpected ResetStrategy.Valid() result")
	}
	if !PlanAssignModeReplace.Valid() || !PlanAssignModeRenew.Valid() || PlanAssignMode("other").Valid() {
		t.Fatal("unexpected PlanAssignMode.Valid() result")
	}
}

func TestUserPendingPlan(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	future := now.Add(24 * time.Hour)

	pending := User{
		ID:        "u-pending",
		GroupID:   PendingPlanGroupID,
		ExpiredAt: &future,
		Banned:    false,
	}
	if !pending.IsPendingPlan() {
		t.Fatal("expected IsPendingPlan() == true for PendingPlanGroupID")
	}
	if pending.IsActive(now) {
		t.Fatal("expected IsActive(now) == false for pending-plan user")
	}

	normal := User{
		ID:      "u-normal",
		GroupID: "group-standard",
	}
	if normal.IsPendingPlan() {
		t.Fatal("expected IsPendingPlan() == false for non-pending group")
	}
	if !normal.IsActive(now) {
		t.Fatal("expected IsActive(now) == true for normal user")
	}
}
