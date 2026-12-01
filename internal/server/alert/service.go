package alert

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"edgelink/internal/domain"
	"edgelink/internal/pkg/crypto"
	"edgelink/internal/server/entitlement"
)

const (
	defaultCooldownSeconds = 300
	defaultDispatchWorkers = 8
	maxDeliveryErrorLen    = 2000
	secretMaskPlaceholder  = "***"
)

var sensitiveChannelKeys = map[string]struct{}{
	"bot_token":    {},
	"hmac_secret":  {},
	"bearer_token": {},
	"password":     {},
}

// ServiceOption configures an alert.Service.
type ServiceOption func(*Service)

// WithLogger configures the logger used for non-fatal alert engine diagnostics.
func WithLogger(l *log.Logger) ServiceOption {
	return func(s *Service) {
		if l != nil {
			s.logger = l
		}
	}
}

// WithHTTPClient configures a custom HTTP client used by Telegram and Webhook senders.
func WithHTTPClient(c *http.Client) ServiceOption {
	return func(s *Service) {
		if c != nil {
			s.httpClient = c
		}
	}
}

// WithSMTPTLSConfig configures a custom base tls.Config used by the SMTP sender.
func WithSMTPTLSConfig(c *tls.Config) ServiceOption {
	return func(s *Service) {
		if c != nil {
			s.smtpTLSConfig = c.Clone()
		}
	}
}

// AlertChannelView is the secret-redacted API representation of domain.AlertChannel.
type AlertChannelView struct {
	ID         string                  `json:"id"`
	Name       string                  `json:"name"`
	Type       domain.AlertChannelType `json:"type"`
	Config     map[string]any          `json:"config"`
	SecretKeys []string                `json:"secret_keys,omitempty"`
	Enabled    bool                    `json:"enabled"`
	CreatedAt  time.Time               `json:"created_at"`
	UpdatedAt  time.Time               `json:"updated_at"`
}

// ChannelInput describes create or partial-update parameters for an alert channel.
type ChannelInput struct {
	Name    *string                  `json:"name,omitempty"`
	Type    *domain.AlertChannelType `json:"type,omitempty"`
	Config  map[string]any           `json:"config,omitempty"`
	Enabled *bool                    `json:"enabled,omitempty"`
}

// RuleThreshold represents parsed JSON settings in AlertRule.ThresholdJSON.
type RuleThreshold struct {
	CooldownSec          int     `json:"cooldown_sec,omitempty"`
	WindowBytesThreshold int64   `json:"window_bytes_threshold,omitempty"`
	BaselineMultiplier   float64 `json:"baseline_multiplier,omitempty"`
	MinBaselineSamples   int     `json:"min_baseline_samples,omitempty"`
	MinAnomalyBytes      int64   `json:"min_anomaly_bytes,omitempty"`
}

// Service manages encrypted alert channels, evaluates HookBus events against AlertRules,
// enforces cooldown deduplication, dispatches notifications, and persists AlertEvents.
type Service struct {
	store         domain.Store
	masterKey     []byte
	bus           *entitlement.HookBus
	logger        *log.Logger
	httpClient    *http.Client
	smtpTLSConfig *tls.Config

	ctx     context.Context
	cancel  context.CancelFunc
	closeMu sync.RWMutex
	closed  atomic.Bool
	wg      sync.WaitGroup
	sem     chan struct{}
	unsub   func()

	cooldownMu sync.Mutex
	lastFired  map[string]time.Time
}

// NewService creates an alert.Service and subscribes to bus if non-nil.
func NewService(store domain.Store, masterKey []byte, bus *entitlement.HookBus, opts ...ServiceOption) *Service {
	keyCopy := make([]byte, len(masterKey))
	copy(keyCopy, masterKey)

	ctx, cancel := context.WithCancel(context.Background())
	svc := &Service{
		store:      store,
		masterKey:  keyCopy,
		bus:        bus,
		logger:     log.New(io.Discard, "", 0),
		httpClient: &http.Client{Timeout: 10 * time.Second},
		ctx:        ctx,
		cancel:     cancel,
		sem:        make(chan struct{}, defaultDispatchWorkers),
		lastFired:  make(map[string]time.Time),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(svc)
		}
	}
	if bus != nil {
		svc.unsub = bus.Subscribe(svc.handleEvent)
	}
	return svc
}

// HookBus returns the HookBus attached to this alert service, if any.
func (s *Service) HookBus() *entitlement.HookBus {
	if s == nil {
		return nil
	}
	return s.bus
}

// Close unsubscribes from HookBus, cancels pending deliveries, and waits for active workers.
func (s *Service) Close() error {
	if s == nil {
		return nil
	}
	if s.unsub != nil {
		s.unsub()
	}
	s.closeMu.Lock()
	alreadyClosed := !s.closed.CompareAndSwap(false, true)
	s.closeMu.Unlock()
	if alreadyClosed {
		s.wg.Wait()
		return nil
	}
	s.cancel()
	s.wg.Wait()
	return nil
}

// CreateChannel validates, encrypts, persists, and returns a redacted AlertChannelView.
func (s *Service) CreateChannel(ctx context.Context, in ChannelInput) (*AlertChannelView, error) {
	if s == nil || s.store == nil {
		return nil, fmt.Errorf("%w: alert service unavailable", domain.ErrInvalidInput)
	}
	if in.Name == nil || strings.TrimSpace(*in.Name) == "" {
		return nil, fmt.Errorf("%w: channel name is required", domain.ErrInvalidInput)
	}
	if in.Type == nil {
		return nil, fmt.Errorf("%w: channel type is required", domain.ErrInvalidInput)
	}
	chType := domain.AlertChannelType(strings.ToLower(strings.TrimSpace(string(*in.Type))))
	if !chType.Valid() {
		return nil, fmt.Errorf("%w: unsupported alert channel type %q", domain.ErrInvalidInput, *in.Type)
	}
	if len(in.Config) == 0 {
		return nil, fmt.Errorf("%w: channel config is required", domain.ErrInvalidInput)
	}

	normalizedCfg, err := normalizeAndValidateConfig(chType, in.Config)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", domain.ErrInvalidInput, err)
	}
	enc, err := s.encryptConfig(normalizedCfg)
	if err != nil {
		return nil, err
	}

	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}

	ch := &domain.AlertChannel{
		ID:        uuid.NewString(),
		Name:      strings.TrimSpace(*in.Name),
		Type:      chType,
		ConfigEnc: enc,
		Enabled:   enabled,
	}
	if err := s.store.CreateAlertChannel(ctx, ch); err != nil {
		return nil, err
	}
	view, err := s.redactChannel(*ch)
	if err != nil {
		return nil, err
	}
	return &view, nil
}

// GetChannel retrieves and redacts a single AlertChannel.
func (s *Service) GetChannel(ctx context.Context, id string) (*AlertChannelView, error) {
	if s == nil || s.store == nil {
		return nil, fmt.Errorf("%w: alert service unavailable", domain.ErrInvalidInput)
	}
	ch, err := s.store.GetAlertChannel(ctx, id)
	if err != nil {
		return nil, err
	}
	view, err := s.redactChannel(*ch)
	if err != nil {
		return nil, err
	}
	return &view, nil
}

// ListChannels lists all AlertChannels with secret values redacted.
func (s *Service) ListChannels(ctx context.Context) ([]AlertChannelView, error) {
	if s == nil || s.store == nil {
		return nil, fmt.Errorf("%w: alert service unavailable", domain.ErrInvalidInput)
	}
	channels, err := s.store.ListAlertChannels(ctx)
	if err != nil {
		return nil, err
	}
	views := make([]AlertChannelView, 0, len(channels))
	for _, ch := range channels {
		view, err := s.redactChannel(ch)
		if err != nil {
			return nil, err
		}
		views = append(views, view)
	}
	return views, nil
}

// UpdateChannel applies partial or full updates to an AlertChannel, preserving existing
// encrypted secrets when config is omitted or masked secrets ("***" / "") are sent back.
func (s *Service) UpdateChannel(ctx context.Context, id string, in ChannelInput) (*AlertChannelView, error) {
	if s == nil || s.store == nil {
		return nil, fmt.Errorf("%w: alert service unavailable", domain.ErrInvalidInput)
	}
	existing, err := s.store.GetAlertChannel(ctx, id)
	if err != nil {
		return nil, err
	}

	if in.Name != nil {
		name := strings.TrimSpace(*in.Name)
		if name == "" {
			return nil, fmt.Errorf("%w: channel name cannot be empty", domain.ErrInvalidInput)
		}
		existing.Name = name
	}
	if in.Type != nil {
		chType := domain.AlertChannelType(strings.ToLower(strings.TrimSpace(string(*in.Type))))
		if !chType.Valid() {
			return nil, fmt.Errorf("%w: unsupported alert channel type %q", domain.ErrInvalidInput, *in.Type)
		}
		existing.Type = chType
	}
	if in.Enabled != nil {
		existing.Enabled = *in.Enabled
	}

	if in.Config != nil {
		var prevCfg map[string]any
		if strings.TrimSpace(existing.ConfigEnc) != "" {
			var decErr error
			prevCfg, decErr = s.decryptConfigMap(existing.ConfigEnc)
			if decErr != nil {
				return nil, decErr
			}
		}
		merged := mergeChannelConfig(prevCfg, in.Config)
		normalized, err := normalizeAndValidateConfig(existing.Type, merged)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", domain.ErrInvalidInput, err)
		}
		enc, err := s.encryptConfig(normalized)
		if err != nil {
			return nil, err
		}
		existing.ConfigEnc = enc
	} else {
		// Ensure existing encrypted config still satisfies current type if type changed.
		existingCfg, err := s.decryptConfigMap(existing.ConfigEnc)
		if err != nil {
			return nil, err
		}
		if _, err := normalizeAndValidateConfig(existing.Type, existingCfg); err != nil {
			return nil, fmt.Errorf("%w: %v", domain.ErrInvalidInput, err)
		}
	}

	if err := s.store.UpdateAlertChannel(ctx, existing); err != nil {
		return nil, err
	}
	view, err := s.redactChannel(*existing)
	if err != nil {
		return nil, err
	}
	return &view, nil
}

// TestChannel dispatches a synthetic test message to the specified AlertChannel.
func (s *Service) TestChannel(ctx context.Context, channelID string) error {
	if s == nil || s.store == nil {
		return fmt.Errorf("%w: alert service unavailable", domain.ErrInvalidInput)
	}
	ch, err := s.store.GetAlertChannel(ctx, channelID)
	if err != nil {
		return err
	}
	payload := AlertPayload{
		EventID:   uuid.NewString(),
		EventType: "system.test",
		Severity:  "info",
		Title:     "EdgeLink Alert Channel Test",
		Message:   fmt.Sprintf("Test notification for alert channel %q (%s).", ch.Name, ch.Type),
		Timestamp: time.Now().UTC(),
	}
	return s.dispatchToChannel(ctx, *ch, payload)
}

func (s *Service) handleEvent(evt domain.Event) {
	s.closeMu.RLock()
	if s.closed.Load() {
		s.closeMu.RUnlock()
		return
	}
	s.wg.Add(1)
	s.closeMu.RUnlock()

	go func() {
		defer s.wg.Done()
		select {
		case s.sem <- struct{}{}:
			defer func() { <-s.sem }()
		case <-s.ctx.Done():
			return
		}
		s.processEvent(s.ctx, evt)
	}()
}

func (s *Service) processEvent(ctx context.Context, evt domain.Event) {
	if s == nil || s.store == nil {
		return
	}
	rules, err := s.store.ListAlertRules(ctx)
	if err != nil {
		s.logger.Printf("alert: list rules failed: %v", err)
		return
	}
	if len(rules) == 0 {
		return
	}

	now := time.Now().UTC()
	dedupKey := extractDedupKey(evt)
	payload := buildAlertPayload(evt)

	for _, rule := range rules {
		if !rule.Enabled || rule.EventType != evt.Type {
			continue
		}
		if evt.Type == domain.EventTrafficAnomaly && !ruleMatchesTrafficAnomaly(rule, evt) {
			continue
		}

		threshold := parseRuleThreshold(rule.ThresholdJSON)
		cooldown := time.Duration(threshold.CooldownSec) * time.Second
		if !s.allowRuleTrigger(rule.ID, evt.Type, dedupKey, cooldown, now) {
			continue
		}

		s.evaluateAndDispatchRule(ctx, rule, payload)
	}
}

func (s *Service) allowRuleTrigger(ruleID string, evType domain.EventType, dedupKey string, cooldown time.Duration, now time.Time) bool {
	if cooldown <= 0 {
		cooldown = defaultCooldownSeconds * time.Second
	}
	key := ruleID + "|" + string(evType) + "|" + dedupKey

	s.cooldownMu.Lock()
	defer s.cooldownMu.Unlock()

	if prev, ok := s.lastFired[key]; ok && now.Sub(prev) < cooldown {
		return false
	}
	s.lastFired[key] = now
	return true
}

func (s *Service) evaluateAndDispatchRule(ctx context.Context, rule domain.AlertRule, payload AlertPayload) {
	var (
		attempted int
		errs      []string
	)
	for _, chID := range rule.ChannelIDs {
		chID = strings.TrimSpace(chID)
		if chID == "" {
			continue
		}
		ch, err := s.store.GetAlertChannel(ctx, chID)
		if err != nil {
			errs = append(errs, fmt.Sprintf("channel %s: %v", chID, err))
			continue
		}
		if !ch.Enabled {
			continue
		}
		attempted++
		sendCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		sendErr := s.dispatchToChannel(sendCtx, *ch, payload)
		cancel()
		if sendErr != nil {
			errs = append(errs, fmt.Sprintf("%s (%s): %v", ch.Name, ch.Type, sendErr))
		}
	}

	if attempted == 0 && len(errs) == 0 {
		return
	}

	status := "sent"
	errMsg := ""
	if len(errs) > 0 {
		status = "failed"
		errMsg = strings.Join(errs, "; ")
		if len(errMsg) > maxDeliveryErrorLen {
			errMsg = errMsg[:maxDeliveryErrorLen]
		}
	}

	ruleID := rule.ID
	var machineIDPtr *string
	if payload.MachineID != "" {
		m := payload.MachineID
		machineIDPtr = &m
	}
	var certIDPtr *string
	if payload.CertificateID != "" {
		c := payload.CertificateID
		certIDPtr = &c
	}

	ev := &domain.AlertEvent{
		RuleID:         &ruleID,
		EventType:      domain.EventType(payload.EventType),
		Severity:       payload.Severity,
		MachineID:      machineIDPtr,
		CertificateID:  certIDPtr,
		Title:          payload.Title,
		Message:        payload.Message,
		DeliveryStatus: status,
		DeliveryError:  errMsg,
		CreatedAt:      time.Now().UTC(),
	}
	persistCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := s.store.CreateAlertEvent(persistCtx, ev); err != nil {
		s.logger.Printf("alert: persist alert_event failed: %v", err)
	}
}

func (s *Service) dispatchToChannel(ctx context.Context, ch domain.AlertChannel, payload AlertPayload) error {
	rawCfg, err := s.decryptConfigBytes(ch.ConfigEnc)
	if err != nil {
		return err
	}
	switch ch.Type {
	case domain.AlertChannelTelegram:
		var cfg TelegramConfig
		if err := json.Unmarshal(rawCfg, &cfg); err != nil {
			return fmt.Errorf("invalid telegram config: %w", err)
		}
		return SendTelegram(ctx, s.httpClient, cfg, payload)
	case domain.AlertChannelWebhook:
		var cfg WebhookConfig
		if err := json.Unmarshal(rawCfg, &cfg); err != nil {
			return fmt.Errorf("invalid webhook config: %w", err)
		}
		return SendWebhook(ctx, s.httpClient, cfg, payload)
	case domain.AlertChannelSMTP:
		var cfg SMTPConfig
		if err := json.Unmarshal(rawCfg, &cfg); err != nil {
			return fmt.Errorf("invalid smtp config: %w", err)
		}
		return sendSMTPWithTLS(ctx, cfg, payload, s.smtpTLSConfig)
	default:
		return fmt.Errorf("unsupported alert channel type %q", ch.Type)
	}
}

func (s *Service) encryptConfig(v any) (string, error) {
	if len(s.masterKey) != 32 {
		return "", fmt.Errorf("%w: alert service requires 32-byte master key", domain.ErrInvalidInput)
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("%w: marshal channel config: %v", domain.ErrInvalidInput, err)
	}
	enc, err := crypto.EncryptAESGCM(s.masterKey, raw)
	if err != nil {
		return "", fmt.Errorf("encrypt channel config: %w", err)
	}
	return enc, nil
}

func (s *Service) decryptConfigBytes(enc string) ([]byte, error) {
	if len(s.masterKey) != 32 {
		return nil, fmt.Errorf("%w: alert service requires 32-byte master key", domain.ErrInvalidInput)
	}
	if strings.TrimSpace(enc) == "" {
		return nil, fmt.Errorf("%w: empty encrypted channel config", domain.ErrInvalidInput)
	}
	raw, err := crypto.DecryptAESGCM(s.masterKey, enc)
	if err != nil {
		return nil, fmt.Errorf("decrypt channel config: %w", err)
	}
	return raw, nil
}

func (s *Service) decryptConfigMap(enc string) (map[string]any, error) {
	raw, err := s.decryptConfigBytes(enc)
	if err != nil {
		return nil, err
	}
	out := make(map[string]any)
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("unmarshal channel config: %w", err)
	}
	return out, nil
}

func (s *Service) redactChannel(ch domain.AlertChannel) (AlertChannelView, error) {
	cfgMap := map[string]any{}
	if strings.TrimSpace(ch.ConfigEnc) != "" {
		decrypted, err := s.decryptConfigMap(ch.ConfigEnc)
		if err != nil {
			return AlertChannelView{}, err
		}
		cfgMap = decrypted
	}

	redacted := make(map[string]any, len(cfgMap))
	var secretKeys []string
	for k, v := range cfgMap {
		if _, isSecret := sensitiveChannelKeys[k]; isSecret {
			strVal := strings.TrimSpace(fmt.Sprint(v))
			if v != nil && strVal != "" {
				secretKeys = append(secretKeys, k)
				redacted[k] = secretMaskPlaceholder
				redacted["has_"+k] = true
			}
			continue
		}
		redacted[k] = v
	}
	sort.Strings(secretKeys)

	return AlertChannelView{
		ID:         ch.ID,
		Name:       ch.Name,
		Type:       ch.Type,
		Config:     redacted,
		SecretKeys: secretKeys,
		Enabled:    ch.Enabled,
		CreatedAt:  ch.CreatedAt,
		UpdatedAt:  ch.UpdatedAt,
	}, nil
}

func mergeChannelConfig(existing, incoming map[string]any) map[string]any {
	merged := make(map[string]any, len(existing)+len(incoming))
	for k, v := range existing {
		merged[k] = v
	}
	for k, v := range incoming {
		if strings.HasPrefix(k, "has_") {
			if _, isSec := sensitiveChannelKeys[strings.TrimPrefix(k, "has_")]; isSec {
				continue
			}
		}
		if _, isSecret := sensitiveChannelKeys[k]; isSecret {
			if v == nil {
				continue
			}
			s := strings.TrimSpace(fmt.Sprint(v))
			if s == "" || s == secretMaskPlaceholder {
				continue
			}
		}
		merged[k] = v
	}
	return merged
}

func normalizeAndValidateConfig(chType domain.AlertChannelType, raw map[string]any) (any, error) {
	b, err := json.Marshal(raw)
	if err != nil {
		return nil, err
	}

	switch chType {
	case domain.AlertChannelTelegram:
		var cfg TelegramConfig
		if err := json.Unmarshal(b, &cfg); err != nil {
			return nil, fmt.Errorf("invalid telegram config: %w", err)
		}
		cfg.BotToken = strings.TrimSpace(cfg.BotToken)
		cfg.ChatID = strings.TrimSpace(cfg.ChatID)
		cfg.APIBaseURL = strings.TrimSpace(cfg.APIBaseURL)
		if cfg.BotToken == "" || cfg.ChatID == "" {
			return nil, errors.New("telegram bot_token and chat_id are required")
		}
		if containsControlChars(cfg.BotToken) || containsControlChars(cfg.ChatID) {
			return nil, errors.New("telegram bot_token and chat_id must not contain control characters")
		}
		if cfg.APIBaseURL != "" {
			validated, err := validateHTTPURL(cfg.APIBaseURL)
			if err != nil {
				return nil, fmt.Errorf("telegram api_base_url: %w", err)
			}
			cfg.APIBaseURL = strings.TrimRight(validated, "/")
		}
		return cfg, nil

	case domain.AlertChannelWebhook:
		var cfg WebhookConfig
		if err := json.Unmarshal(b, &cfg); err != nil {
			return nil, fmt.Errorf("invalid webhook config: %w", err)
		}
		validatedURL, err := validateHTTPURL(cfg.URL)
		if err != nil {
			return nil, fmt.Errorf("webhook %w", err)
		}
		cfg.URL = validatedURL
		cfg.BearerToken = strings.TrimSpace(cfg.BearerToken)
		if cfg.TimeoutSec < 0 || cfg.TimeoutSec > 60 {
			return nil, errors.New("webhook timeout_sec must be between 0 and 60")
		}
		if cfg.TimeoutSec == 0 {
			cfg.TimeoutSec = int(defaultWebhookTimeout / time.Second)
		}
		for k, v := range cfg.Headers {
			if !isValidHTTPHeaderName(k) || containsControlChars(v) {
				return nil, fmt.Errorf("invalid webhook header %q", k)
			}
		}
		return cfg, nil

	case domain.AlertChannelSMTP:
		// Support string-typed port or comma-separated `to` gracefully.
		cleaned := make(map[string]any, len(raw))
		for k, v := range raw {
			cleaned[k] = v
		}
		if rawTo, ok := cleaned["to"].(string); ok {
			parts := strings.Split(rawTo, ",")
			var list []string
			for _, p := range parts {
				if t := strings.TrimSpace(p); t != "" {
					list = append(list, t)
				}
			}
			cleaned["to"] = list
		}
		if rawPort, ok := cleaned["port"].(string); ok {
			if parsed, err := strconv.Atoi(strings.TrimSpace(rawPort)); err == nil {
				cleaned["port"] = parsed
			}
		}
		b, err = json.Marshal(cleaned)
		if err != nil {
			return nil, err
		}
		var cfg SMTPConfig
		if err := json.Unmarshal(b, &cfg); err != nil {
			return nil, fmt.Errorf("invalid smtp config: %w", err)
		}
		cfg.Host = strings.TrimSpace(cfg.Host)
		cfg.Username = strings.TrimSpace(cfg.Username)
		cfg.From = strings.TrimSpace(cfg.From)
		cfg.TLSMode = strings.ToLower(strings.TrimSpace(cfg.TLSMode))
		if cfg.TLSMode == "" {
			cfg.TLSMode = "starttls"
		}
		switch cfg.TLSMode {
		case "none", "starttls", "tls", "auto":
		default:
			return nil, fmt.Errorf("unsupported smtp tls_mode %q", cfg.TLSMode)
		}
		if cfg.Host == "" || containsControlChars(cfg.Host) {
			return nil, errors.New("smtp host is required")
		}
		if cfg.Port <= 0 || cfg.Port > 65535 {
			return nil, errors.New("smtp port must be between 1 and 65535")
		}
		if cfg.From == "" || containsControlChars(cfg.From) {
			return nil, errors.New("smtp from address is required")
		}
		if containsControlChars(cfg.Username) {
			return nil, errors.New("smtp username must not contain control characters")
		}
		var to []string
		for _, r := range cfg.To {
			trimmed := strings.TrimSpace(r)
			if trimmed == "" {
				continue
			}
			if containsControlChars(trimmed) {
				return nil, errors.New("smtp recipient must not contain control characters")
			}
			to = append(to, trimmed)
		}
		if len(to) == 0 {
			return nil, errors.New("smtp requires at least one recipient in to")
		}
		cfg.To = to
		return cfg, nil

	default:
		return nil, fmt.Errorf("unsupported alert channel type %q", chType)
	}
}

func parseRuleThreshold(raw string) RuleThreshold {
	out := RuleThreshold{CooldownSec: defaultCooldownSeconds}
	if strings.TrimSpace(raw) == "" {
		return out
	}
	_ = json.Unmarshal([]byte(raw), &out)
	if out.CooldownSec <= 0 {
		out.CooldownSec = defaultCooldownSeconds
	}
	return out
}

func ruleMatchesTrafficAnomaly(rule domain.AlertRule, evt domain.Event) bool {
	if evt.Payload != nil {
		if rawIDs, ok := evt.Payload["matched_rule_ids"]; ok {
			switch ids := rawIDs.(type) {
			case []string:
				for _, id := range ids {
					if id == rule.ID {
						return true
					}
				}
				return false
			case []any:
				for _, item := range ids {
					if s, ok := item.(string); ok && s == rule.ID {
						return true
					}
				}
				return false
			}
		}
		if wb, ok := int64FromPayload(evt.Payload["window_bytes"]); ok {
			th := parseRuleThreshold(rule.ThresholdJSON)
			if th.WindowBytesThreshold > 0 && wb < th.WindowBytesThreshold {
				return false
			}
		}
	}
	return true
}

func extractDedupKey(evt domain.Event) string {
	if evt.Payload == nil {
		return "global"
	}
	var parts []string
	for _, key := range []string{"machine_id", "certificate_id", "user_id", "node_id", "deployment_id"} {
		if s := stringFromPayload(evt.Payload, key); s != "" {
			parts = append(parts, key+"="+s)
		}
	}
	if len(parts) == 0 {
		return "global"
	}
	return strings.Join(parts, "&")
}

func buildAlertPayload(evt domain.Event) AlertPayload {
	ts := evt.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	machineID := stringFromPayload(evt.Payload, "machine_id")
	certID := stringFromPayload(evt.Payload, "certificate_id")

	severity := "info"
	title := fmt.Sprintf("Event %s", evt.Type)
	message := fmt.Sprintf("EdgeLink emitted event %s.", evt.Type)

	switch evt.Type {
	case domain.EventNodeOffline:
		severity = "critical"
		name := firstNonEmptyStr(stringFromPayload(evt.Payload, "machine_name"), machineID, "unknown")
		title = fmt.Sprintf("Edge node offline: %s", name)
		message = fmt.Sprintf("Edge node %s (%s) disconnected and did not reconnect within the grace period.", name, machineID)
	case domain.EventNodeOnline:
		severity = "info"
		name := firstNonEmptyStr(stringFromPayload(evt.Payload, "machine_name"), machineID, "unknown")
		title = fmt.Sprintf("Edge node back online: %s", name)
		message = fmt.Sprintf("Edge node %s (%s) reconnected to center.", name, machineID)
	case domain.EventTrafficExceeded:
		severity = "warning"
		user := firstNonEmptyStr(stringFromPayload(evt.Payload, "username"), stringFromPayload(evt.Payload, "user_id"), "unknown")
		title = fmt.Sprintf("User traffic quota exceeded: %s", user)
		message = fmt.Sprintf("User %s reached traffic quota on machine %s.", user, machineID)
	case domain.EventTrafficAnomaly:
		severity = "critical"
		wb, _ := int64FromPayload(evt.Payload["window_bytes"])
		title = fmt.Sprintf("Traffic anomaly on machine %s", firstNonEmptyStr(machineID, "unknown"))
		message = fmt.Sprintf("Machine %s reported %d bytes in the latest window, exceeding configured anomaly threshold.", machineID, wb)
	case domain.EventCertRenewed:
		severity = "info"
		title = fmt.Sprintf("Certificate renewed: %s", firstNonEmptyStr(certID, "unknown"))
		message = fmt.Sprintf("Certificate %s was renewed successfully.", certID)
	case domain.EventCertRenewFailed:
		severity = "critical"
		errText := stringFromPayload(evt.Payload, "error")
		title = fmt.Sprintf("Certificate renewal/deploy failed: %s", firstNonEmptyStr(certID, "unknown"))
		message = fmt.Sprintf("Certificate %s failed: %s", certID, firstNonEmptyStr(errText, "unknown error"))
	case domain.EventAgentUpgraded:
		severity = "info"
		ver := stringFromPayload(evt.Payload, "target_version")
		title = fmt.Sprintf("Edge agent upgraded: %s", firstNonEmptyStr(machineID, "unknown"))
		message = fmt.Sprintf("Edge node %s upgraded to %s.", machineID, firstNonEmptyStr(ver, "latest"))
	}

	return AlertPayload{
		EventID:       evt.ID,
		EventType:     string(evt.Type),
		Severity:      severity,
		Title:         title,
		Message:       message,
		MachineID:     machineID,
		CertificateID: certID,
		Payload:       evt.Payload,
		Timestamp:     ts,
	}
}

func stringFromPayload(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return strings.TrimSpace(fmt.Sprint(v))
}

func int64FromPayload(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case int:
		return int64(n), true
	case float64:
		return int64(n), true
	case json.Number:
		parsed, err := n.Int64()
		return parsed, err == nil
	default:
		return 0, false
	}
}

func firstNonEmptyStr(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
