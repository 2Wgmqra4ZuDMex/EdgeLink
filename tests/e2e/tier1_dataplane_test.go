//go:build e2e

package e2e

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// ============================================================================
// Tier 1 Data Plane (E5: Nodes/Groups, E6: Users, E7: Subscriptions, E8: Agent/WS)
// ============================================================================

type threeProtoFixture struct {
	MachineID    string
	MachineTok   string
	VLESSInbID   string
	VLESSInbTag  string
	Hy2InbID     string
	Hy2InbTag    string
	TrojanInbID  string
	TrojanInbTag string
	VLESSNodeID  string
	Hy2NodeID    string
	TrojanNodeID string
	GroupID      string
	UserID       string
	UserUUID     string
	SubToken     string
	RealityPub   string
	RealitySID   string
}

func setupThreeProtoFixture(t *testing.T, env *targetEnv, region, dnsMode string) threeProtoFixture {
	t.Helper()
	sfx := randomHex(4)
	mObj, mTok := env.Client.CreateMachine(t, map[string]any{
		"name":          "fix-edge-" + sfx,
		"region":        region,
		"public_ip":     "203.0.113.88",
		"network_mode":  "public",
		"edge_443_mode": "singbox_direct",
		"dns_mode":      dnsMode,
	})
	mid := strField(mObj, "id")

	priv, pub, sid := env.Client.GenerateRealityKeypair(t)
	vlessSettings, _ := json.Marshal(map[string]any{
		"flow":        "xtls-rprx-vision",
		"private_key": priv,
		"public_key":  pub,
		"short_id":    sid,
		"short_ids":   []string{sid},
		"server_name": "www.apple.com",
		"handshake":   map[string]any{"server": "www.apple.com", "server_port": 443},
	})
	vlessInb := env.Client.CreateInbound(t, map[string]any{
		"machine_id":    mid,
		"tag":           "in-vless-" + sfx,
		"protocol":      "vless",
		"listen":        "0.0.0.0",
		"listen_port":   14430,
		"tls_mode":      "reality",
		"settings_json": string(vlessSettings),
		"enabled":       true,
	})

	hy2Settings, _ := json.Marshal(map[string]any{
		"up_mbps":       100,
		"down_mbps":     200,
		"obfs":          "salamander",
		"obfs_password": "hy2-obfs-pw-" + sfx,
		"server_name":   "hy2.example.net",
	})
	hy2Inb := env.Client.CreateInbound(t, map[string]any{
		"machine_id":    mid,
		"tag":           "in-hy2-" + sfx,
		"protocol":      "hysteria2",
		"listen":        "0.0.0.0",
		"listen_port":   18443,
		"tls_mode":      "acme_cert",
		"settings_json": string(hy2Settings),
		"enabled":       true,
	})

	trojanSettings, _ := json.Marshal(map[string]any{
		"server_name": "trojan.example.net",
	})
	trojanInb := env.Client.CreateInbound(t, map[string]any{
		"machine_id":    mid,
		"tag":           "in-trojan-" + sfx,
		"protocol":      "trojan",
		"listen":        "0.0.0.0",
		"listen_port":   19443,
		"tls_mode":      "acme_cert",
		"settings_json": string(trojanSettings),
		"enabled":       true,
	})

	nVLESS := env.Client.CreateNode(t, map[string]any{
		"name":        "Reality-" + sfx,
		"inbound_id":  strField(vlessInb, "id"),
		"server_addr": "203.0.113.88",
		"server_port": 14430,
		"sni":         "www.apple.com",
		"tls_enabled": true,
		"rate":        1.0,
		"sort_order":  1,
		"visible":     true,
	})
	nHy2 := env.Client.CreateNode(t, map[string]any{
		"name":        "Hy2-" + sfx,
		"inbound_id":  strField(hy2Inb, "id"),
		"server_addr": "203.0.113.88",
		"server_port": 18443,
		"sni":         "hy2.example.net",
		"tls_enabled": true,
		"rate":        1.0,
		"sort_order":  2,
		"visible":     true,
	})
	nTrojan := env.Client.CreateNode(t, map[string]any{
		"name":        "Trojan-" + sfx,
		"inbound_id":  strField(trojanInb, "id"),
		"server_addr": "203.0.113.88",
		"server_port": 19443,
		"sni":         "trojan.example.net",
		"tls_enabled": true,
		"rate":        1.0,
		"sort_order":  3,
		"visible":     true,
	})

	grp := env.Client.CreateGroup(t, map[string]any{
		"name":                        "grp-" + sfx,
		"default_traffic_limit_bytes": 10737418240,
		"reset_strategy":              "monthly",
		"speed_limit_mbps":            500,
		"device_limit":                5,
	})
	gid := strField(grp, "id")
	env.Client.BindGroupNodes(t, gid, []string{
		strField(nVLESS, "id"),
		strField(nHy2, "id"),
		strField(nTrojan, "id"),
	})

	usr := env.Client.CreateUser(t, map[string]any{
		"username":            "user-" + sfx,
		"email":               "user-" + sfx + "@example.com",
		"group_id":            gid,
		"traffic_limit_bytes": 10737418240,
		"expired_at":          time.Now().Add(30 * 24 * time.Hour).Unix(),
	})

	return threeProtoFixture{
		MachineID:    mid,
		MachineTok:   mTok,
		VLESSInbID:   strField(vlessInb, "id"),
		VLESSInbTag:  "in-vless-" + sfx,
		Hy2InbID:     strField(hy2Inb, "id"),
		Hy2InbTag:    "in-hy2-" + sfx,
		TrojanInbID:  strField(trojanInb, "id"),
		TrojanInbTag: "in-trojan-" + sfx,
		VLESSNodeID:  strField(nVLESS, "id"),
		Hy2NodeID:    strField(nHy2, "id"),
		TrojanNodeID: strField(nTrojan, "id"),
		GroupID:      gid,
		UserID:       strField(usr, "id"),
		UserUUID:     strField(usr, "uuid"),
		SubToken:     strField(usr, "sub_token"),
		RealityPub:   pub,
		RealitySID:   sid,
	}
}

// --- E5: Node & User Group Management (5 tests) ---

func TestTier1_E5_CreateLogicalNodeWithRate(t *testing.T) {
	env := requireBootstrappedTarget(t)
	mObj, _ := env.Client.CreateMachine(t, map[string]any{
		"name": "e5-m-" + randomHex(4), "region": "HK", "public_ip": "198.51.100.81",
		"network_mode": "public", "edge_443_mode": "nginx_stream_sni", "dns_mode": "system",
	})
	inb := env.Client.CreateInbound(t, map[string]any{
		"machine_id": strField(mObj, "id"), "tag": "e5-in-" + randomHex(3),
		"protocol": "trojan", "listen": "127.0.0.1", "listen_port": 10086,
		"tls_mode": "none", "settings_json": "{}", "enabled": true,
	})
	node := env.Client.CreateNode(t, map[string]any{
		"name":        "Premium-HK",
		"inbound_id":  strField(inb, "id"),
		"server_addr": "hk.example.com",
		"server_port": 443,
		"sni":         "hk.example.com",
		"tls_enabled": true,
		"rate":        1.5,
		"sort_order":  10,
		"visible":     true,
	})
	if strField(node, "name") != "Premium-HK" {
		t.Fatalf("node name = %q, want Premium-HK", strField(node, "name"))
	}
	if float64Field(node, "rate") != 1.5 {
		t.Fatalf("node rate = %v, want 1.5", float64Field(node, "rate"))
	}
	if !boolField(node, "visible") {
		t.Fatal("node visible = false, want true")
	}
}

func TestTier1_E5_UpdateAndDeleteNode(t *testing.T) {
	env := requireBootstrappedTarget(t)
	mObj, _ := env.Client.CreateMachine(t, map[string]any{
		"name": "e5-ud-m-" + randomHex(4), "region": "SG", "public_ip": "198.51.100.82",
		"network_mode": "public", "edge_443_mode": "singbox_direct", "dns_mode": "system",
	})
	inb := env.Client.CreateInbound(t, map[string]any{
		"machine_id": strField(mObj, "id"), "tag": "e5-ud-in-" + randomHex(3),
		"protocol": "trojan", "listen": "0.0.0.0", "listen_port": 10087,
		"tls_mode": "none", "settings_json": "{}", "enabled": true,
	})
	node := env.Client.CreateNode(t, map[string]any{
		"name": "SG-Node", "inbound_id": strField(inb, "id"),
		"server_addr": "sg.example.com", "server_port": 443, "rate": 1.0, "sort_order": 1, "visible": true,
	})
	nid := strField(node, "id")

	uCode, _, uRaw, err := env.Client.DoRaw(http.MethodPut, env.AdminPath+"/api/nodes/"+url.PathEscape(nid), map[string]any{
		"name": "SG-Node-Updated", "inbound_id": strField(inb, "id"),
		"server_addr": "sg2.example.com", "server_port": 8443, "rate": 2.0, "sort_order": 5, "visible": false,
	}, nil)
	if err != nil || uCode != http.StatusOK {
		t.Fatalf("PUT /nodes/%s failed: code=%d err=%v body=%s", nid, uCode, err, string(uRaw))
	}
	var upd map[string]any
	_ = json.Unmarshal(uRaw, &upd)
	upd = unwrapObj(upd)
	if float64Field(upd, "rate") != 2.0 || int64Field(upd, "server_port") != 8443 {
		t.Fatalf("updated node unexpected: %s", string(uRaw))
	}

	dCode, _, _, err := env.Client.DoRaw(http.MethodDelete, env.AdminPath+"/api/nodes/"+url.PathEscape(nid), nil, nil)
	if err != nil || (dCode != http.StatusOK && dCode != http.StatusNoContent) {
		t.Fatalf("DELETE /nodes/%s failed: code=%d err=%v", nid, dCode, err)
	}
	gCode, _, _, _ := env.Client.DoRaw(http.MethodGet, env.AdminPath+"/api/nodes/"+url.PathEscape(nid), nil, nil)
	if gCode != http.StatusNotFound {
		t.Fatalf("GET /nodes/%s after delete returned %d, want 404", nid, gCode)
	}
}

func TestTier1_E5_CreateAndListUserGroup(t *testing.T) {
	env := requireBootstrappedTarget(t)
	gName := "e5-vip-" + randomHex(4)
	grp := env.Client.CreateGroup(t, map[string]any{
		"name":                        gName,
		"default_traffic_limit_bytes": 5368709120,
		"reset_strategy":              "monthly",
		"speed_limit_mbps":            200,
		"device_limit":                3,
		"remark":                      "VIP group",
	})
	gid := strField(grp, "id")
	route := env.Client.resolveGroupsRoute(t)
	code, _, raw, err := env.Client.DoRaw(http.MethodGet, env.AdminPath+"/api"+route, nil, nil)
	if err != nil || code != http.StatusOK {
		t.Fatalf("GET %s failed: code=%d err=%v", route, code, err)
	}
	items, err := extractList(raw)
	if err != nil {
		t.Fatalf("parse %s list: %v", route, err)
	}
	found := false
	for _, it := range items {
		if strField(it, "id") == gid && strField(it, "name") == gName {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("created group %s missing from list", gid)
	}
}

func TestTier1_E5_BindNodesToUserGroup(t *testing.T) {
	env := requireBootstrappedTarget(t)
	fix := setupThreeProtoFixture(t, env, "US", "system")

	subCode, _, body := env.Client.FetchSub(t, fix.SubToken, "format=singbox", "")
	if subCode != http.StatusOK {
		t.Fatalf("GET /sub/%s status = %d, want 200", fix.SubToken, subCode)
	}
	obs, err := ParseSingBoxOutboundsJSON(body)
	if err != nil {
		t.Fatalf("parse sing-box sub: %v", err)
	}
	if len(obs) != 3 {
		t.Fatalf("expected 3 authorized nodes in subscription, got %d", len(obs))
	}
}

func TestTier1_E5_ReplaceGroupNodeBindings(t *testing.T) {
	env := requireBootstrappedTarget(t)
	fix := setupThreeProtoFixture(t, env, "US", "system")

	// Replace binding to only the Trojan node.
	env.Client.BindGroupNodes(t, fix.GroupID, []string{fix.TrojanNodeID})

	subCode, _, body := env.Client.FetchSub(t, fix.SubToken, "format=singbox", "")
	if subCode != http.StatusOK {
		t.Fatalf("GET /sub/%s status = %d, want 200", fix.SubToken, subCode)
	}
	obs, err := ParseSingBoxOutboundsJSON(body)
	if err != nil {
		t.Fatalf("parse sing-box sub: %v", err)
	}
	if len(obs) != 1 || obs[0].Type != "trojan" {
		t.Fatalf("after replacing group_nodes with Trojan only, got outbounds=%+v", obs)
	}
}

// --- E6: User CRUD, Ban, Expiry & Quota (5 tests) ---

func TestTier1_E6_CreateUserGeneratesUUIDAndSubToken(t *testing.T) {
	env := requireBootstrappedTarget(t)
	grp := env.Client.CreateGroup(t, map[string]any{"name": "e6-g-" + randomHex(4)})
	usr := env.Client.CreateUser(t, map[string]any{
		"username":            "e6-u-" + randomHex(4),
		"email":               "e6@example.com",
		"group_id":            strField(grp, "id"),
		"traffic_limit_bytes": 1000000,
	})
	uuidVal := strField(usr, "uuid")
	subTok := strField(usr, "sub_token")
	if len(uuidVal) < 32 || !strings.Contains(uuidVal, "-") {
		t.Fatalf("expected auto-generated UUIDv4, got %q", uuidVal)
	}
	if len(subTok) < 8 {
		t.Fatalf("expected auto-generated sub_token, got %q", subTok)
	}
	if _, hasPW := usr["password_hash"]; hasPW && strField(usr, "password_hash") != "" {
		t.Fatal("user response must not leak password_hash")
	}
}

func TestTier1_E6_ListAndGetUser(t *testing.T) {
	env := requireBootstrappedTarget(t)
	grp := env.Client.CreateGroup(t, map[string]any{"name": "e6-lg-" + randomHex(4)})
	uname := "e6-lu-" + randomHex(4)
	usr := env.Client.CreateUser(t, map[string]any{
		"username":            uname,
		"group_id":            strField(grp, "id"),
		"traffic_limit_bytes": 2048000,
	})
	uid := strField(usr, "id")

	code, fetched, _ := env.Client.GetUser(t, uid)
	if code != http.StatusOK || strField(fetched, "username") != uname {
		t.Fatalf("GET /users/%s failed: code=%d fetched=%v", uid, code, fetched)
	}
	if int64Field(fetched, "traffic_limit_bytes") != 2048000 {
		t.Fatalf("traffic_limit_bytes = %d, want 2048000", int64Field(fetched, "traffic_limit_bytes"))
	}
	if boolField(fetched, "banned") {
		t.Fatal("new user should not be banned")
	}

	lCode, _, lRaw, err := env.Client.DoRaw(http.MethodGet, env.AdminPath+"/api/users", nil, nil)
	if err != nil || lCode != http.StatusOK {
		t.Fatalf("GET /users failed: code=%d err=%v", lCode, err)
	}
	items, err := extractList(lRaw)
	if err != nil {
		t.Fatalf("parse /users list: %v", err)
	}
	found := false
	for _, it := range items {
		if strField(it, "id") == uid {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("created user %s missing from GET /users", uid)
	}
}

func TestTier1_E6_UpdateUserQuotaAndExpiry(t *testing.T) {
	env := requireBootstrappedTarget(t)
	g1 := env.Client.CreateGroup(t, map[string]any{"name": "e6-g1-" + randomHex(4)})
	g2 := env.Client.CreateGroup(t, map[string]any{"name": "e6-g2-" + randomHex(4)})
	usr := env.Client.CreateUser(t, map[string]any{
		"username":            "e6-upd-" + randomHex(4),
		"group_id":            strField(g1, "id"),
		"traffic_limit_bytes": 1000,
	})
	uid := strField(usr, "id")
	newExp := time.Now().Add(60 * 24 * time.Hour).Unix()

	updated := env.Client.UpdateUser(t, uid, map[string]any{
		"username":            strField(usr, "username"),
		"group_id":            strField(g2, "id"),
		"traffic_limit_bytes": 9999999,
		"expired_at":          newExp,
	})
	if strField(updated, "group_id") != strField(g2, "id") {
		t.Fatalf("group_id = %q, want %q", strField(updated, "group_id"), strField(g2, "id"))
	}
	if int64Field(updated, "traffic_limit_bytes") != 9999999 {
		t.Fatalf("traffic_limit_bytes = %d, want 9999999", int64Field(updated, "traffic_limit_bytes"))
	}
	if int64Field(updated, "expired_at") != newExp {
		t.Fatalf("expired_at = %d, want %d", int64Field(updated, "expired_at"), newExp)
	}
}

func TestTier1_E6_BanAndUnbanUser(t *testing.T) {
	env := requireBootstrappedTarget(t)
	fix := setupThreeProtoFixture(t, env, "US", "system")

	_, mBefore, _ := env.Client.GetMachine(t, fix.MachineID)
	v0 := int64Field(mBefore, "desired_version")

	banned := env.Client.UpdateUser(t, fix.UserID, map[string]any{
		"username": "user-ban-" + randomHex(2),
		"group_id": fix.GroupID,
		"banned":   true,
	})
	if !boolField(banned, "banned") {
		t.Fatal("expected banned=true after update")
	}
	_, mAfterBan, _ := env.Client.GetMachine(t, fix.MachineID)
	v1 := int64Field(mAfterBan, "desired_version")
	if v1 <= v0 {
		t.Fatalf("expected desired_version bump on ban: %d -> %d", v0, v1)
	}

	unbanned := env.Client.UpdateUser(t, fix.UserID, map[string]any{
		"username": strField(banned, "username"),
		"group_id": fix.GroupID,
		"banned":   false,
	})
	if boolField(unbanned, "banned") {
		t.Fatal("expected banned=false after unban")
	}
	_, mAfterUnban, _ := env.Client.GetMachine(t, fix.MachineID)
	if int64Field(mAfterUnban, "desired_version") <= v1 {
		t.Fatalf("expected desired_version bump on unban: %d -> %d", v1, int64Field(mAfterUnban, "desired_version"))
	}
}

func TestTier1_E6_DeleteUser(t *testing.T) {
	env := requireBootstrappedTarget(t)
	fix := setupThreeProtoFixture(t, env, "US", "system")
	_, mBefore, _ := env.Client.GetMachine(t, fix.MachineID)
	v0 := int64Field(mBefore, "desired_version")

	dCode, _, _, err := env.Client.DoRaw(http.MethodDelete, env.AdminPath+"/api/users/"+url.PathEscape(fix.UserID), nil, nil)
	if err != nil || (dCode != http.StatusOK && dCode != http.StatusNoContent) {
		t.Fatalf("DELETE /users/%s failed: code=%d err=%v", fix.UserID, dCode, err)
	}
	gCode, _, _ := env.Client.GetUser(t, fix.UserID)
	if gCode != http.StatusNotFound {
		t.Fatalf("GET /users/%s after delete returned %d, want 404", fix.UserID, gCode)
	}
	_, mAfter, _ := env.Client.GetMachine(t, fix.MachineID)
	if int64Field(mAfter, "desired_version") <= v0 {
		t.Fatalf("expected desired_version bump on user delete: %d -> %d", v0, int64Field(mAfter, "desired_version"))
	}
}

// --- E7: Pure-Node Subscriptions (5 tests) ---

func TestTier1_E7_ClashYAMLFormatPureNodes(t *testing.T) {
	env := requireBootstrappedTarget(t)
	fix := setupThreeProtoFixture(t, env, "US", "system")

	code, hdr, raw := env.Client.FetchSub(t, fix.SubToken, "format=clash", "clash-verge/v2.2.3")
	if code != http.StatusOK {
		t.Fatalf("GET /sub/%s?format=clash status = %d, want 200 (body=%s)", fix.SubToken, code, string(raw))
	}
	if ct := strings.ToLower(hdr.Get("Content-Type")); !strings.Contains(ct, "yaml") && !strings.Contains(ct, "text/plain") {
		t.Fatalf("unexpected Clash Content-Type %q", ct)
	}
	proxies, err := ParseClashProxiesYAML(string(raw))
	if err != nil {
		t.Fatalf("ParseClashProxiesYAML failed: %v\nbody:\n%s", err, string(raw))
	}
	if len(proxies) != 3 {
		t.Fatalf("expected 3 Clash proxies, got %d", len(proxies))
	}
	names := make([]string, 0, len(proxies))
	for _, p := range proxies {
		ValidateClashProtocolFields(t, p)
		names = append(names, p.Name)
	}
	AssertUniqueRegionPrefixedNames(t, names, "US")
}

func TestTier1_E7_SingBoxJSONFormatPureNodes(t *testing.T) {
	env := requireBootstrappedTarget(t)
	fix := setupThreeProtoFixture(t, env, "JP", "system")

	code, _, raw := env.Client.FetchSub(t, fix.SubToken, "format=singbox", "")
	if code != http.StatusOK {
		t.Fatalf("GET /sub/%s?format=singbox status = %d, want 200", fix.SubToken, code)
	}
	obs, err := ParseSingBoxOutboundsJSON(raw)
	if err != nil {
		t.Fatalf("ParseSingBoxOutboundsJSON failed: %v\nbody:\n%s", err, string(raw))
	}
	if len(obs) != 3 {
		t.Fatalf("expected 3 sing-box outbounds, got %d", len(obs))
	}
	ValidateSingBoxOutboundsJSON(t, obs, fix.UserUUID)
	seenTypes := map[string]bool{}
	names := make([]string, 0, len(obs))
	for _, ob := range obs {
		seenTypes[strings.ToLower(ob.Type)] = true
		names = append(names, ob.Tag)
	}
	for _, want := range []string{"vless", "hysteria2", "trojan"} {
		if !seenTypes[want] {
			t.Fatalf("sing-box subscription missing protocol %q (got %v)", want, seenTypes)
		}
	}
	AssertUniqueRegionPrefixedNames(t, names, "JP")
}

func TestTier1_E7_Base64URIListFormat(t *testing.T) {
	env := requireBootstrappedTarget(t)
	fix := setupThreeProtoFixture(t, env, "SG", "system")

	code, _, raw := env.Client.FetchSub(t, fix.SubToken, "format=base64", "")
	if code != http.StatusOK {
		t.Fatalf("GET /sub/%s?format=base64 status = %d, want 200", fix.SubToken, code)
	}
	uris, err := ParseBase64URIList(string(raw))
	if err != nil {
		t.Fatalf("ParseBase64URIList failed: %v", err)
	}
	if len(uris) != 3 {
		t.Fatalf("expected 3 URIs in base64 subscription, got %d", len(uris))
	}
	seenSchemes := map[string]bool{}
	names := make([]string, 0, len(uris))
	for _, u := range uris {
		seenSchemes[u.Scheme] = true
		if u.UserInfo != fix.UserUUID {
			t.Fatalf("URI %q credential = %q, want user UUID %q", u.RawURI, u.UserInfo, fix.UserUUID)
		}
		names = append(names, u.Name)
	}
	if !seenSchemes["vless"] || (!seenSchemes["hysteria2"] && !seenSchemes["hy2"]) || !seenSchemes["trojan"] {
		t.Fatalf("base64 URIs missing expected schemes, got %v", seenSchemes)
	}
	AssertUniqueRegionPrefixedNames(t, names, "SG")
}

func TestTier1_E7_RegionPrefixAndDuplicateNameDedup(t *testing.T) {
	env := requireBootstrappedTarget(t)
	sfx := randomHex(4)
	mObj, _ := env.Client.CreateMachine(t, map[string]any{
		"name": "dup-jp-" + sfx, "region": "JP", "public_ip": "203.0.113.99",
		"network_mode": "public", "edge_443_mode": "singbox_direct", "dns_mode": "system",
	})
	inb1 := env.Client.CreateInbound(t, map[string]any{
		"machine_id": strField(mObj, "id"), "tag": "dup-in1-" + sfx,
		"protocol": "trojan", "listen": "0.0.0.0", "listen_port": 21001,
		"tls_mode": "none", "settings_json": "{}", "enabled": true,
	})
	inb2 := env.Client.CreateInbound(t, map[string]any{
		"machine_id": strField(mObj, "id"), "tag": "dup-in2-" + sfx,
		"protocol": "trojan", "listen": "0.0.0.0", "listen_port": 21002,
		"tls_mode": "none", "settings_json": "{}", "enabled": true,
	})
	// Intentionally identical logical node names.
	n1 := env.Client.CreateNode(t, map[string]any{
		"name": "Tokyo-Core", "inbound_id": strField(inb1, "id"),
		"server_addr": "jp1.example.com", "server_port": 21001, "rate": 1.0, "visible": true,
	})
	n2 := env.Client.CreateNode(t, map[string]any{
		"name": "Tokyo-Core", "inbound_id": strField(inb2, "id"),
		"server_addr": "jp2.example.com", "server_port": 21002, "rate": 1.0, "visible": true,
	})
	grp := env.Client.CreateGroup(t, map[string]any{"name": "dup-g-" + sfx})
	env.Client.BindGroupNodes(t, strField(grp, "id"), []string{strField(n1, "id"), strField(n2, "id")})
	usr := env.Client.CreateUser(t, map[string]any{
		"username": "dup-u-" + sfx, "group_id": strField(grp, "id"),
	})
	subTok := strField(usr, "sub_token")

	// Check Clash YAML
	cCode, _, cRaw := env.Client.FetchSub(t, subTok, "format=clash", "")
	if cCode != http.StatusOK {
		t.Fatalf("clash status = %d", cCode)
	}
	proxies, err := ParseClashProxiesYAML(string(cRaw))
	if err != nil {
		t.Fatalf("ParseClashProxiesYAML: %v", err)
	}
	if len(proxies) != 2 {
		t.Fatalf("expected 2 proxies, got %d", len(proxies))
	}
	AssertUniqueRegionPrefixedNames(t, []string{proxies[0].Name, proxies[1].Name}, "JP")

	// Check sing-box JSON
	sCode, _, sRaw := env.Client.FetchSub(t, subTok, "format=singbox", "")
	if sCode != http.StatusOK {
		t.Fatalf("singbox status = %d", sCode)
	}
	obs, err := ParseSingBoxOutboundsJSON(sRaw)
	if err != nil {
		t.Fatalf("ParseSingBoxOutboundsJSON: %v", err)
	}
	if len(obs) != 2 {
		t.Fatalf("expected 2 outbounds, got %d", len(obs))
	}
	AssertUniqueRegionPrefixedNames(t, []string{obs[0].Tag, obs[1].Tag}, "JP")
}

func TestTier1_E7_SubscriptionUserinfoHeader(t *testing.T) {
	env := requireBootstrappedTarget(t)
	grp := env.Client.CreateGroup(t, map[string]any{"name": "ui-g-" + randomHex(4)})
	exp := time.Now().Add(7 * 24 * time.Hour).Unix()
	limit := int64(5368709120)
	usr := env.Client.CreateUser(t, map[string]any{
		"username":            "ui-u-" + randomHex(4),
		"group_id":            strField(grp, "id"),
		"traffic_limit_bytes": limit,
		"expired_at":          exp,
	})
	code, hdr, _ := env.Client.FetchSub(t, strField(usr, "sub_token"), "format=base64", "")
	if code != http.StatusOK {
		t.Fatalf("GET /sub status = %d, want 200", code)
	}
	ui, err := ParseSubUserinfo(hdr.Get("Subscription-Userinfo"))
	if err != nil {
		t.Fatalf("ParseSubUserinfo failed: %v", err)
	}
	if ui.Upload != 0 || ui.Download != 0 || ui.Total != limit || ui.Expire != exp {
		t.Fatalf("Subscription-Userinfo mismatch: got=%+v want(up=0,down=0,total=%d,expire=%d)", ui, limit, exp)
	}
}

// --- E8: Agent WS Sync, Autonomy & Traffic (5 tests) ---

func TestTier1_E8_AgentWSAuthAndSyncDesiredState(t *testing.T) {
	env := requireBootstrappedTarget(t)
	fix := setupThreeProtoFixture(t, env, "US", "unbound_local")

	ws, welcome, err := authenticateAgentWS(t, env.BaseURL, fix.MachineTok, 0)
	if err != nil {
		t.Fatalf("WS auth failed: %v", err)
	}
	defer ws.Close()
	if welcome.Type != "auth.welcome" {
		t.Fatalf("expected auth.welcome, got %q", welcome.Type)
	}

	syncEnv, err := ws.ReadUntilType("sync.desired_state", 8*time.Second)
	if err != nil {
		t.Fatalf("expected sync.desired_state after auth.welcome: %v", err)
	}
	ver, cfgJSON, shaHex := extractSingBoxFromDesiredState(t, syncEnv)
	if ver <= 0 {
		t.Fatalf("expected positive desired_version, got %d", ver)
	}
	sum := sha256.Sum256(cfgJSON)
	if shaHex != "" && !strings.EqualFold(shaHex, hex.EncodeToString(sum[:])) {
		t.Fatalf("sha256 mismatch: header=%q actual=%q", shaHex, hex.EncodeToString(sum[:]))
	}
	ValidateSingBoxCompiledConfig(t, cfgJSON, CompiledConfigExpectation{
		ExpectUnboundDNS: true,
		MustIncludeCreds: []string{fix.UserUUID},
		MinInboundCount:  3,
	})
}

func TestTier1_E8_ApplyResultUpdatesAppliedVersion(t *testing.T) {
	env := requireBootstrappedTarget(t)
	fix := setupThreeProtoFixture(t, env, "US", "system")

	ws, _, err := authenticateAgentWS(t, env.BaseURL, fix.MachineTok, 0)
	if err != nil {
		t.Fatalf("WS auth: %v", err)
	}
	defer ws.Close()

	syncEnv, err := ws.ReadUntilType("sync.desired_state", 8*time.Second)
	if err != nil {
		t.Fatalf("read sync.desired_state: %v", err)
	}
	ver, _, _ := extractSingBoxFromDesiredState(t, syncEnv)

	if err := ws.SendEnvelope("apply.result", fix.MachineID, map[string]any{
		"desired_version": ver,
		"status":          "applied",
		"steps": map[string]any{
			"singbox": map[string]any{"status": "applied", "duration_ms": 42},
		},
		"error_message": "",
	}); err != nil {
		t.Fatalf("send apply.result: %v", err)
	}

	waitUntil(t, 5*time.Second, "machine applied_version == desired_version", func() (bool, error) {
		_, m, _ := env.Client.GetMachine(t, fix.MachineID)
		return int64Field(m, "applied_version") == ver, nil
	})
}

func TestTier1_E8_HeartbeatTelemetryUpdatesMachine(t *testing.T) {
	env := requireBootstrappedTarget(t)
	mObj, mTok := env.Client.CreateMachine(t, map[string]any{
		"name": "e8-hb-" + randomHex(4), "region": "DE", "public_ip": "198.51.100.120",
		"network_mode": "public", "edge_443_mode": "nginx_stream_sni", "dns_mode": "system",
	})
	mid := strField(mObj, "id")

	ws, _, err := authenticateAgentWS(t, env.BaseURL, mTok, 0)
	if err != nil {
		t.Fatalf("WS auth: %v", err)
	}
	defer ws.Close()

	if err := ws.SendEnvelope("heartbeat.telemetry", mid, map[string]any{
		"cpu_pct":         37.5,
		"mem_used_bytes":  268435456,
		"mem_total_bytes": 1073741824,
		"uptime_sec":      12345,
		"nginx_alive":     true,
		"singbox_alive":   true,
		"active_conns":    17,
		"applied_version": int64Field(mObj, "desired_version"),
	}); err != nil {
		t.Fatalf("send heartbeat.telemetry: %v", err)
	}

	waitUntil(t, 5*time.Second, "telemetry persisted on machine", func() (bool, error) {
		_, m, raw := env.Client.GetMachine(t, mid)
		return strField(m, "status") == "online" && strings.Contains(string(raw), "12345"), nil
	})
}

func TestTier1_E8_TrafficReportBillingAndAck(t *testing.T) {
	env := requireBootstrappedTarget(t)
	sfx := randomHex(4)
	mObj, mTok := env.Client.CreateMachine(t, map[string]any{
		"name": "e8-tr-" + sfx, "region": "JP", "public_ip": "203.0.113.130",
		"network_mode": "public", "edge_443_mode": "singbox_direct", "dns_mode": "system",
	})
	mid := strField(mObj, "id")
	inbTag := "in-tr-" + sfx
	inb := env.Client.CreateInbound(t, map[string]any{
		"machine_id": mid, "tag": inbTag, "protocol": "trojan",
		"listen": "0.0.0.0", "listen_port": 22001, "tls_mode": "none", "settings_json": "{}", "enabled": true,
	})
	node := env.Client.CreateNode(t, map[string]any{
		"name": "Rate2x-" + sfx, "inbound_id": strField(inb, "id"),
		"server_addr": "203.0.113.130", "server_port": 22001, "rate": 2.0, "visible": true,
	})
	grp := env.Client.CreateGroup(t, map[string]any{"name": "tr-g-" + sfx})
	env.Client.BindGroupNodes(t, strField(grp, "id"), []string{strField(node, "id")})
	usr := env.Client.CreateUser(t, map[string]any{
		"username": "tr-u-" + sfx, "group_id": strField(grp, "id"), "traffic_limit_bytes": 100000000,
	})
	uid := strField(usr, "id")
	uUUID := strField(usr, "uuid")

	ws, _, err := authenticateAgentWS(t, env.BaseURL, mTok, 0)
	if err != nil {
		t.Fatalf("WS auth: %v", err)
	}
	defer ws.Close()

	repID := "rep-" + randomHex(8)
	now := time.Now().Unix()
	if err := ws.SendEnvelope("traffic.report", mid, map[string]any{
		"report_id":    repID,
		"window_start": now - 60,
		"window_end":   now,
		"records": []map[string]any{
			{
				"user_uuid":   uUUID,
				"inbound_tag": inbTag,
				"up_bytes":    1000,
				"down_bytes":  3000,
			},
		},
	}); err != nil {
		t.Fatalf("send traffic.report: %v", err)
	}

	ackEnv, err := ws.ReadUntilType("traffic.ack", 8*time.Second)
	if err != nil {
		t.Fatalf("expected traffic.ack: %v", err)
	}
	var ackPayload map[string]any
	if err := json.Unmarshal(ackEnv.Payload, &ackPayload); err != nil {
		t.Fatalf("unmarshal traffic.ack: %v", err)
	}
	if strField(ackPayload, "report_id") != repID {
		t.Fatalf("traffic.ack report_id = %q, want %q", strField(ackPayload, "report_id"), repID)
	}

	// Rate = 2.0 => up_bytes = 2000, down_bytes = 6000.
	waitUntil(t, 5*time.Second, "user traffic scaled by rate=2.0", func() (bool, error) {
		_, u, _ := env.Client.GetUser(t, uid)
		return int64Field(u, "traffic_used_up") == 2000 && int64Field(u, "traffic_used_down") == 6000, nil
	})
}

func TestTier1_E8_RealAgentBinarySyncsAndWritesStateJSON(t *testing.T) {
	env := requireBootstrappedTarget(t)
	agentBin := requireAgentBin(t)
	fix := setupThreeProtoFixture(t, env, "US", "unbound_local")

	ag := startSpawnedAgent(t, agentBin, agentOptions{
		ServerBaseURL: env.BaseURL,
		MachineToken:  fix.MachineTok,
	})

	waitUntil(t, 15*time.Second, "agent applies desired_version and writes state.json", func() (bool, error) {
		_, m, _ := env.Client.GetMachine(t, fix.MachineID)
		dv := int64Field(m, "desired_version")
		av := int64Field(m, "applied_version")
		if dv <= 0 || av != dv || strField(m, "status") != "online" {
			return false, nil
		}
		_, err := os.Stat(ag.StateJSONPath())
		return err == nil, nil
	})

	stateBytes, err := os.ReadFile(ag.StateJSONPath())
	if err != nil {
		t.Fatalf("read state.json: %v", err)
	}
	if !strings.Contains(string(stateBytes), fix.UserUUID) {
		t.Fatalf("state.json does not contain active user UUID %q", fix.UserUUID)
	}
	if stubLog := ag.ReadStubLog(); stubLog != "" {
		if !strings.Contains(stubLog, `"check_ok"`) {
			t.Fatalf("expected sing-box check_ok in stub log, got:\n%s", stubLog)
		}
	}
}
