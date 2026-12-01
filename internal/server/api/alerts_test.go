package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
)

func TestAPI_AlertsChannelsRulesEventsAndSecretRedaction(t *testing.T) {
	srv, st, _, _ := newTestAPIServer(t, "/ops_alert")
	token, _ := bootstrapAndLogin(t, srv)
	authHdr := map[string]string{"Authorization": "Bearer " + token}

	// Stealth 404 & unauthorized checks.
	if rec := doReq(t, srv, http.MethodGet, "/api/alerts/channels", nil, nil); rec.Code != http.StatusNotFound {
		t.Fatalf("stealth /api/alerts/channels = %d, want 404", rec.Code)
	}
	if rec := doReq(t, srv, http.MethodGet, "/ops_alert/api/alerts/channels", nil, nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /api/alerts/channels = %d, want 401", rec.Code)
	}

	// Mock Webhook receiver.
	var (
		whMu   sync.Mutex
		whHits int
	)
	const whHMAC = "api_test_hmac_secret"
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("X-EdgeLink-Signature"), "sha256=") {
			http.Error(w, "missing signature", http.StatusBadRequest)
			return
		}
		whMu.Lock()
		whHits++
		whMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	// 1. Invalid channel requests return 400.
	badType := doReq(t, srv, http.MethodPost, "/ops_alert/api/alerts/channels", map[string]any{
		"name":   "bad",
		"type":   "slack",
		"config": map[string]any{"url": "https://example.com"},
	}, authHdr)
	if badType.Code != http.StatusBadRequest {
		t.Fatalf("invalid channel type status = %d, want 400", badType.Code)
	}
	badTG := doReq(t, srv, http.MethodPost, "/ops_alert/api/alerts/channels", map[string]any{
		"name":   "tg-empty",
		"type":   "telegram",
		"config": map[string]any{"bot_token": "", "chat_id": "123"},
	}, authHdr)
	if badTG.Code != http.StatusBadRequest {
		t.Fatalf("empty telegram bot_token status = %d, want 400", badTG.Code)
	}

	// 2. Create webhook channel -> secrets MUST be redacted in response & list.
	createCh := doReq(t, srv, http.MethodPost, "/ops_alert/api/alerts/channels", map[string]any{
		"name": "crud-wh",
		"type": "webhook",
		"config": map[string]any{
			"url":         whSrv.URL + "/notify",
			"hmac_secret": whHMAC,
		},
		"enabled": true,
	}, authHdr)
	if createCh.Code != http.StatusCreated {
		t.Fatalf("POST /api/alerts/channels = %d: %s", createCh.Code, createCh.Body.String())
	}
	if strings.Contains(createCh.Body.String(), whHMAC) {
		t.Fatalf("POST /api/alerts/channels leaked hmac_secret: %s", createCh.Body.String())
	}
	var chResp struct {
		ID         string   `json:"id"`
		Name       string   `json:"name"`
		SecretKeys []string `json:"secret_keys"`
	}
	_ = json.Unmarshal(createCh.Body.Bytes(), &chResp)
	if chResp.ID == "" || len(chResp.SecretKeys) != 1 || chResp.SecretKeys[0] != "hmac_secret" {
		t.Fatalf("unexpected channel response: %+v", chResp)
	}

	listCh := doReq(t, srv, http.MethodGet, "/ops_alert/api/alerts/channels", nil, authHdr)
	if listCh.Code != http.StatusOK || strings.Contains(listCh.Body.String(), whHMAC) {
		t.Fatalf("GET /api/alerts/channels failed or leaked secret: %d %s", listCh.Code, listCh.Body.String())
	}

	// 3. Partial PUT update without config preserves encrypted HMAC secret.
	putCh := doReq(t, srv, http.MethodPut, "/ops_alert/api/alerts/channels/"+chResp.ID, map[string]any{
		"name":    "crud-wh-v2",
		"enabled": false,
	}, authHdr)
	if putCh.Code != http.StatusOK {
		t.Fatalf("PUT /api/alerts/channels/{id} = %d: %s", putCh.Code, putCh.Body.String())
	}
	if strings.Contains(putCh.Body.String(), whHMAC) {
		t.Fatalf("PUT /api/alerts/channels/{id} leaked secret: %s", putCh.Body.String())
	}

	// Test delivery still uses preserved HMAC secret!
	testRec := doReq(t, srv, http.MethodPost, "/ops_alert/api/alerts/channels/"+chResp.ID+"/test", nil, authHdr)
	if testRec.Code != http.StatusOK {
		t.Fatalf("POST /api/alerts/channels/{id}/test = %d: %s", testRec.Code, testRec.Body.String())
	}
	whMu.Lock()
	hits := whHits
	whMu.Unlock()
	if hits != 1 {
		t.Fatalf("expected 1 webhook test delivery, got %d", hits)
	}

	// 4. AlertRule validation (invalid event_type or unknown channel_id -> 400).
	badRuleEvt := doReq(t, srv, http.MethodPost, "/ops_alert/api/alerts/rules", map[string]any{
		"name":        "bad-evt",
		"event_type":  "unknown.event",
		"channel_ids": []string{chResp.ID},
	}, authHdr)
	if badRuleEvt.Code != http.StatusBadRequest {
		t.Fatalf("invalid rule event_type = %d, want 400", badRuleEvt.Code)
	}
	badRuleCh := doReq(t, srv, http.MethodPost, "/ops_alert/api/alerts/rules", map[string]any{
		"name":        "bad-ch",
		"event_type":  "node.offline",
		"channel_ids": []string{"nonexistent-channel"},
	}, authHdr)
	if badRuleCh.Code != http.StatusBadRequest {
		t.Fatalf("nonexistent rule channel_id = %d, want 400", badRuleCh.Code)
	}

	// Create valid rule + partial PUT update.
	createRule := doReq(t, srv, http.MethodPost, "/ops_alert/api/alerts/rules", map[string]any{
		"name":           "Offline Rule",
		"event_type":     "node.offline",
		"threshold_json": `{"cooldown_sec":120}`,
		"channel_ids":    []string{chResp.ID},
		"enabled":        true,
	}, authHdr)
	if createRule.Code != http.StatusCreated {
		t.Fatalf("POST /api/alerts/rules = %d: %s", createRule.Code, createRule.Body.String())
	}
	var ruleResp domain.AlertRule
	_ = json.Unmarshal(createRule.Body.Bytes(), &ruleResp)

	putRule := doReq(t, srv, http.MethodPut, "/ops_alert/api/alerts/rules/"+ruleResp.ID, map[string]any{
		"name":    "Offline Rule V2",
		"enabled": false,
	}, authHdr)
	if putRule.Code != http.StatusOK {
		t.Fatalf("PUT /api/alerts/rules/{id} = %d: %s", putRule.Code, putRule.Body.String())
	}
	var updatedRule domain.AlertRule
	_ = json.Unmarshal(putRule.Body.Bytes(), &updatedRule)
	if updatedRule.Name != "Offline Rule V2" || updatedRule.Enabled || updatedRule.EventType != domain.EventNodeOffline || len(updatedRule.ChannelIDs) != 1 {
		t.Fatalf("unexpected updated rule: %+v", updatedRule)
	}

	// 5. AlertEvents listing + limit validation.
	if err := st.CreateAlertEvent(t.Context(), &domain.AlertEvent{
		RuleID:         &ruleResp.ID,
		EventType:      domain.EventNodeOffline,
		Severity:       "critical",
		Title:          "Node down",
		Message:        "lost connection",
		DeliveryStatus: "sent",
	}); err != nil {
		t.Fatalf("CreateAlertEvent: %v", err)
	}

	for _, badLimit := range []string{"abc", "0", "-5"} {
		rec := doReq(t, srv, http.MethodGet, "/ops_alert/api/alerts/events?limit="+badLimit, nil, authHdr)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("GET /api/alerts/events?limit=%s = %d, want 400", badLimit, rec.Code)
		}
	}
	evRec := doReq(t, srv, http.MethodGet, "/ops_alert/api/alerts/events?limit=10", nil, authHdr)
	if evRec.Code != http.StatusOK {
		t.Fatalf("GET /api/alerts/events = %d: %s", evRec.Code, evRec.Body.String())
	}
	var events []domain.AlertEvent
	_ = json.Unmarshal(evRec.Body.Bytes(), &events)
	if len(events) != 1 || events[0].DeliveryStatus != "sent" {
		t.Fatalf("unexpected alert events: %+v", events)
	}

	// 6. Delete rule & channel cleanly.
	if delR := doReq(t, srv, http.MethodDelete, "/ops_alert/api/alerts/rules/"+ruleResp.ID, nil, authHdr); delR.Code != http.StatusOK {
		t.Fatalf("DELETE rule = %d: %s", delR.Code, delR.Body.String())
	}
	if delC := doReq(t, srv, http.MethodDelete, "/ops_alert/api/alerts/channels/"+chResp.ID, nil, authHdr); delC.Code != http.StatusOK {
		t.Fatalf("DELETE channel = %d: %s", delC.Code, delC.Body.String())
	}
	_ = crypto.ComputeHMACSHA256Hex
}

func TestAPI_AlertRuleChannelIDsValidation(t *testing.T) {
	srv, _, _, _ := newTestAPIServer(t, "/ops_alert_rules")
	token, _ := bootstrapAndLogin(t, srv)
	authHdr := map[string]string{"Authorization": "Bearer " + token}

	createCh := doReq(t, srv, http.MethodPost, "/ops_alert_rules/api/alerts/channels", map[string]any{
		"name":   "rule-val-wh",
		"type":   "webhook",
		"config": map[string]any{"url": "https://example.invalid/hook"},
	}, authHdr)
	if createCh.Code != http.StatusCreated {
		t.Fatalf("POST channel = %d: %s", createCh.Code, createCh.Body.String())
	}
	var ch struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(createCh.Body.Bytes(), &ch)

	// POST omitting channel_ids -> 400.
	if rec := doReq(t, srv, http.MethodPost, "/ops_alert_rules/api/alerts/rules", map[string]any{
		"name":       "missing-ch",
		"event_type": "node.offline",
	}, authHdr); rec.Code != http.StatusBadRequest {
		t.Fatalf("POST rule omitting channel_ids = %d, want 400 (%s)", rec.Code, rec.Body.String())
	}

	// POST with empty channel_ids [] -> 400.
	if rec := doReq(t, srv, http.MethodPost, "/ops_alert_rules/api/alerts/rules", map[string]any{
		"name":        "empty-ch",
		"event_type":  "node.offline",
		"channel_ids": []string{},
	}, authHdr); rec.Code != http.StatusBadRequest {
		t.Fatalf("POST rule with empty channel_ids = %d, want 400 (%s)", rec.Code, rec.Body.String())
	}

	// Valid POST -> 201.
	createRule := doReq(t, srv, http.MethodPost, "/ops_alert_rules/api/alerts/rules", map[string]any{
		"name":        "valid-rule",
		"event_type":  "node.offline",
		"channel_ids": []string{ch.ID},
	}, authHdr)
	if createRule.Code != http.StatusCreated {
		t.Fatalf("POST valid rule = %d: %s", createRule.Code, createRule.Body.String())
	}
	var rule domain.AlertRule
	_ = json.Unmarshal(createRule.Body.Bytes(), &rule)

	// PUT with explicit channel_ids: [] -> 400.
	if rec := doReq(t, srv, http.MethodPut, "/ops_alert_rules/api/alerts/rules/"+rule.ID, map[string]any{
		"channel_ids": []string{},
	}, authHdr); rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT rule with empty channel_ids = %d, want 400 (%s)", rec.Code, rec.Body.String())
	}

	// PATCH omitting channel_ids -> 200 and preserves existing channel_ids.
	patchRec := doReq(t, srv, http.MethodPatch, "/ops_alert_rules/api/alerts/rules/"+rule.ID, map[string]any{
		"name": "valid-rule-patched",
	}, authHdr)
	if patchRec.Code != http.StatusOK {
		t.Fatalf("PATCH partial rule = %d: %s", patchRec.Code, patchRec.Body.String())
	}
	var patched domain.AlertRule
	_ = json.Unmarshal(patchRec.Body.Bytes(), &patched)
	if patched.Name != "valid-rule-patched" || len(patched.ChannelIDs) != 1 || patched.ChannelIDs[0] != ch.ID {
		t.Fatalf("PATCH partial rule did not preserve channel_ids: %+v", patched)
	}
}

func TestAPI_AlertErrorScrubbingHeaderValidationAndPartialUpdateDecryptErr(t *testing.T) {
	srv, st, _, _ := newTestAPIServer(t, "/ops_alert_sec")
	token, _ := bootstrapAndLogin(t, srv)
	authHdr := map[string]string{"Authorization": "Bearer " + token}

	const (
		bearerSecret = "api_probe_bearer_secret"
		hmacSecret   = "api_probe_hmac_secret"
		tgToken      = "123456:ABC/DEF+XYZ"
	)

	whFailSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "denied auth="+r.Header.Get("Authorization")+" hmac="+hmacSecret, http.StatusBadRequest)
	}))
	defer whFailSrv.Close()

	tgFailSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "invalid path "+r.URL.EscapedPath(), http.StatusUnauthorized)
	}))
	defer tgFailSrv.Close()

	// Invalid webhook header name -> 400.
	badHdr := doReq(t, srv, http.MethodPost, "/ops_alert_sec/api/alerts/channels", map[string]any{
		"name": "bad-hdr-wh",
		"type": "webhook",
		"config": map[string]any{
			"url":     whFailSrv.URL,
			"headers": map[string]any{"Bad Header: foo": "val"},
		},
	}, authHdr)
	if badHdr.Code != http.StatusBadRequest {
		t.Fatalf("invalid webhook header status = %d, want 400", badHdr.Code)
	}

	// Webhook test error scrubs bearer_token and hmac_secret from 502 response.
	whCreate := doReq(t, srv, http.MethodPost, "/ops_alert_sec/api/alerts/channels", map[string]any{
		"name": "scrub-wh",
		"type": "webhook",
		"config": map[string]any{
			"url":          whFailSrv.URL + "/hook",
			"hmac_secret":  hmacSecret,
			"bearer_token": bearerSecret,
		},
	}, authHdr)
	if whCreate.Code != http.StatusCreated {
		t.Fatalf("POST webhook = %d: %s", whCreate.Code, whCreate.Body.String())
	}
	var whResp struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(whCreate.Body.Bytes(), &whResp)

	whTest := doReq(t, srv, http.MethodPost, "/ops_alert_sec/api/alerts/channels/"+whResp.ID+"/test", nil, authHdr)
	if whTest.Code != http.StatusBadGateway {
		t.Fatalf("POST webhook test = %d, want 502 (%s)", whTest.Code, whTest.Body.String())
	}
	if strings.Contains(whTest.Body.String(), bearerSecret) || strings.Contains(whTest.Body.String(), hmacSecret) {
		t.Fatalf("webhook 502 response leaked secrets: %s", whTest.Body.String())
	}

	// Telegram test error scrubs raw and percent-encoded token from 502 response.
	tgCreate := doReq(t, srv, http.MethodPost, "/ops_alert_sec/api/alerts/channels", map[string]any{
		"name": "scrub-tg",
		"type": "telegram",
		"config": map[string]any{
			"bot_token":    tgToken,
			"chat_id":      "123",
			"api_base_url": tgFailSrv.URL,
		},
	}, authHdr)
	if tgCreate.Code != http.StatusCreated {
		t.Fatalf("POST telegram = %d: %s", tgCreate.Code, tgCreate.Body.String())
	}
	var tgResp struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(tgCreate.Body.Bytes(), &tgResp)

	tgTest := doReq(t, srv, http.MethodPost, "/ops_alert_sec/api/alerts/channels/"+tgResp.ID+"/test", nil, authHdr)
	if tgTest.Code != http.StatusBadGateway {
		t.Fatalf("POST telegram test = %d, want 502 (%s)", tgTest.Code, tgTest.Body.String())
	}
	if strings.Contains(tgTest.Body.String(), tgToken) || strings.Contains(tgTest.Body.String(), "123456:ABC%2FDEF+XYZ") {
		t.Fatalf("telegram 502 response leaked bot_token: %s", tgTest.Body.String())
	}

	// Corrupted config_enc on partial PUT returns 500 (not 400 validation error) and preserves DB row.
	rawTG, err := st.GetAlertChannel(t.Context(), tgResp.ID)
	if err != nil {
		t.Fatalf("GetAlertChannel: %v", err)
	}
	rawTG.ConfigEnc = "corrupted-ciphertext"
	if err := st.UpdateAlertChannel(t.Context(), rawTG); err != nil {
		t.Fatalf("UpdateAlertChannel: %v", err)
	}
	corruptPut := doReq(t, srv, http.MethodPut, "/ops_alert_sec/api/alerts/channels/"+tgResp.ID, map[string]any{
		"config": map[string]any{"chat_id": "456"},
	}, authHdr)
	if corruptPut.Code != http.StatusInternalServerError {
		t.Fatalf("PUT with corrupted config_enc = %d, want 500 (%s)", corruptPut.Code, corruptPut.Body.String())
	}
	afterTG, err := st.GetAlertChannel(t.Context(), tgResp.ID)
	if err != nil || afterTG.ConfigEnc != "corrupted-ciphertext" {
		t.Fatalf("corrupted config_enc was overwritten: %+v err=%v", afterTG, err)
	}
}
