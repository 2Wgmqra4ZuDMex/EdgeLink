package alert

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"strconv"
	"strings"
	"time"

	"edgelink/internal/pkg/crypto"
)

const (
	defaultTelegramAPIBase = "https://api.telegram.org"
	defaultWebhookTimeout  = 10 * time.Second
	defaultSMTPTimeout     = 15 * time.Second
	maxResponseBodyBytes   = 4096
)

// AlertPayload is the structured alert notification delivered to external channels.
type AlertPayload struct {
	EventID       string         `json:"event_id,omitempty"`
	EventType     string         `json:"event_type"`
	Severity      string         `json:"severity"`
	Title         string         `json:"title"`
	Message       string         `json:"message"`
	MachineID     string         `json:"machine_id,omitempty"`
	CertificateID string         `json:"certificate_id,omitempty"`
	Payload       map[string]any `json:"payload,omitempty"`
	Timestamp     time.Time      `json:"timestamp"`
}

// TelegramConfig configures a Telegram Bot API alert channel.
type TelegramConfig struct {
	BotToken   string `json:"bot_token"`
	ChatID     string `json:"chat_id"`
	APIBaseURL string `json:"api_base_url,omitempty"`
}

// WebhookConfig configures an HTTP Webhook alert channel.
type WebhookConfig struct {
	URL         string            `json:"url"`
	HMACSecret  string            `json:"hmac_secret,omitempty"`
	BearerToken string            `json:"bearer_token,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	TimeoutSec  int               `json:"timeout_sec,omitempty"`
}

// SMTPConfig configures an SMTP email alert channel.
type SMTPConfig struct {
	Host     string   `json:"host"`
	Port     int      `json:"port"`
	Username string   `json:"username,omitempty"`
	Password string   `json:"password,omitempty"`
	From     string   `json:"from"`
	To       []string `json:"to"`
	TLSMode  string   `json:"tls_mode,omitempty"` // "none" | "starttls" | "tls" | "auto"
}

func containsControlChars(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}

// isValidHTTPHeaderName checks whether name is a valid RFC 7230 §3.2.6 token.
func isValidHTTPHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			continue
		}
		switch c {
		case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
			continue
		default:
			return false
		}
	}
	return true
}

func scrubSecret(msg string, secrets ...string) string {
	out := msg
	for _, sec := range secrets {
		if sec != "" {
			out = strings.ReplaceAll(out, sec, "[REDACTED]")
		}
	}
	return out
}

func validateHTTPURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || containsControlChars(trimmed) {
		return "", fmt.Errorf("url is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid url: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || strings.TrimSpace(u.Host) == "" {
		return "", fmt.Errorf("url must use http or https scheme with host")
	}
	return trimmed, nil
}

// SendTelegram posts a formatted alert message to Telegram Bot API sendMessage.
func SendTelegram(ctx context.Context, client *http.Client, cfg TelegramConfig, payload AlertPayload) error {
	token := strings.TrimSpace(cfg.BotToken)
	chatID := strings.TrimSpace(cfg.ChatID)
	if token == "" || chatID == "" {
		return fmt.Errorf("telegram bot_token and chat_id are required")
	}

	baseURL := strings.TrimSpace(cfg.APIBaseURL)
	if baseURL == "" {
		baseURL = defaultTelegramAPIBase
	}
	var err error
	baseURL, err = validateHTTPURL(baseURL)
	if err != nil {
		return fmt.Errorf("telegram api_base_url: %w", err)
	}
	baseURL = strings.TrimRight(baseURL, "/")
	escapedPathToken := url.PathEscape(token)
	escapedQueryToken := url.QueryEscape(token)
	endpoint := baseURL + "/bot" + escapedPathToken + "/sendMessage"

	text := formatTelegramMessage(payload)
	bodyBytes, err := json.Marshal(map[string]any{
		"chat_id":                  chatID,
		"text":                     text,
		"disable_web_page_preview": true,
	})
	if err != nil {
		return fmt.Errorf("telegram marshal: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return fmt.Errorf("telegram request: %s", scrubSecret(err.Error(), escapedPathToken, escapedQueryToken, token))
	}
	req.Header.Set("Content-Type", "application/json")

	httpClient := cloneHTTPClientWithTimeout(client, 10*time.Second)
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("telegram send: %s", scrubSecret(err.Error(), escapedPathToken, escapedQueryToken, token))
	}
	defer resp.Body.Close()

	respRaw, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("telegram HTTP %d: %s", resp.StatusCode, scrubSecret(strings.TrimSpace(string(respRaw)), escapedPathToken, escapedQueryToken, token))
	}

	var tgResp struct {
		OK          bool   `json:"ok"`
		Description string `json:"description"`
	}
	if len(bytes.TrimSpace(respRaw)) > 0 && json.Unmarshal(respRaw, &tgResp) == nil {
		if !tgResp.OK {
			desc := strings.TrimSpace(tgResp.Description)
			if desc == "" {
				desc = "unknown telegram error"
			}
			return fmt.Errorf("telegram API error: %s", scrubSecret(desc, escapedPathToken, escapedQueryToken, token))
		}
	}
	return nil
}

func formatTelegramMessage(p AlertPayload) string {
	var b strings.Builder
	sev := strings.ToUpper(strings.TrimSpace(p.Severity))
	if sev == "" {
		sev = "INFO"
	}
	fmt.Fprintf(&b, "[EdgeLink][%s] %s\n", sev, strings.TrimSpace(p.Title))
	if strings.TrimSpace(p.EventType) != "" {
		fmt.Fprintf(&b, "Event: %s\n", p.EventType)
	}
	if strings.TrimSpace(p.Message) != "" {
		fmt.Fprintf(&b, "%s\n", strings.TrimSpace(p.Message))
	}
	if !p.Timestamp.IsZero() {
		fmt.Fprintf(&b, "Time: %s", p.Timestamp.UTC().Format(time.RFC3339))
	}
	return strings.TrimSpace(b.String())
}

// SendWebhook posts JSON alert payloads to an HTTP/HTTPS endpoint with optional HMAC-SHA256 signing.
func SendWebhook(ctx context.Context, client *http.Client, cfg WebhookConfig, payload AlertPayload) error {
	targetURL, err := validateHTTPURL(cfg.URL)
	if err != nil {
		return fmt.Errorf("webhook %w", err)
	}
	for k, v := range cfg.Headers {
		if !isValidHTTPHeaderName(k) || containsControlChars(v) {
			return fmt.Errorf("webhook contains invalid header %q", k)
		}
	}

	timeout := defaultWebhookTimeout
	if cfg.TimeoutSec > 0 {
		sec := cfg.TimeoutSec
		if sec > 60 {
			sec = 60
		}
		timeout = time.Duration(sec) * time.Second
	}

	if payload.Timestamp.IsZero() {
		payload.Timestamp = time.Now().UTC()
	}
	bodyBytes, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("webhook marshal: %w", err)
	}

	trimmedBearer := strings.TrimSpace(cfg.BearerToken)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(bodyBytes))
	if err != nil {
		return fmt.Errorf("webhook request: %s", scrubSecret(err.Error(), cfg.HMACSecret, cfg.BearerToken, trimmedBearer))
	}
	for k, v := range cfg.Headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("Content-Type", "application/json")
	if trimmedBearer != "" {
		req.Header.Set("Authorization", "Bearer "+trimmedBearer)
	}
	if cfg.HMACSecret != "" {
		sig := crypto.ComputeHMACSHA256Hex(cfg.HMACSecret, string(bodyBytes))
		req.Header.Set("X-EdgeLink-Signature", "sha256="+sig)
	}

	httpClient := cloneHTTPClientWithTimeout(client, timeout)
	resp, err := httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("webhook send: %s", scrubSecret(err.Error(), cfg.HMACSecret, cfg.BearerToken, trimmedBearer))
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBodyBytes))
		return fmt.Errorf("webhook HTTP %d: %s", resp.StatusCode, scrubSecret(strings.TrimSpace(string(raw)), cfg.HMACSecret, cfg.BearerToken, trimmedBearer))
	}
	return nil
}

// SendSMTP delivers an alert email using pure-Go net/smtp with configurable TLS modes.
func SendSMTP(ctx context.Context, cfg SMTPConfig, payload AlertPayload) error {
	return sendSMTPWithTLS(ctx, cfg, payload, nil)
}

func sendSMTPWithTLS(ctx context.Context, cfg SMTPConfig, payload AlertPayload, baseTLS *tls.Config) error {
	host := strings.TrimSpace(cfg.Host)
	from := strings.TrimSpace(cfg.From)
	if host == "" || containsControlChars(host) {
		return fmt.Errorf("smtp host is invalid")
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		return fmt.Errorf("smtp port %d out of range", cfg.Port)
	}
	if from == "" || containsControlChars(from) {
		return fmt.Errorf("smtp from address is invalid")
	}
	if containsControlChars(cfg.Username) {
		return fmt.Errorf("smtp username contains invalid control characters")
	}
	rcpts := make([]string, 0, len(cfg.To))
	for _, r := range cfg.To {
		trimmed := strings.TrimSpace(r)
		if trimmed == "" {
			continue
		}
		if containsControlChars(trimmed) {
			return fmt.Errorf("smtp recipient contains invalid control characters")
		}
		rcpts = append(rcpts, trimmed)
	}
	if len(rcpts) == 0 {
		return fmt.Errorf("smtp recipient list is empty")
	}

	tlsMode := strings.ToLower(strings.TrimSpace(cfg.TLSMode))
	if tlsMode == "" {
		tlsMode = "starttls"
	}
	switch tlsMode {
	case "none", "starttls", "tls", "auto":
	default:
		return fmt.Errorf("unsupported smtp tls_mode %q", cfg.TLSMode)
	}

	addr := net.JoinHostPort(host, strconv.Itoa(cfg.Port))
	dialer := &net.Dialer{Timeout: defaultSMTPTimeout}

	tlsCfg := &tls.Config{
		ServerName: host,
		MinVersion: tls.VersionTLS12,
	}
	if baseTLS != nil {
		tlsCfg = baseTLS.Clone()
		if tlsCfg.ServerName == "" {
			tlsCfg.ServerName = host
		}
		if tlsCfg.MinVersion == 0 {
			tlsCfg.MinVersion = tls.VersionTLS12
		}
	}

	var (
		conn net.Conn
		err  error
	)
	if tlsMode == "tls" {
		tlsDialer := &tls.Dialer{
			NetDialer: dialer,
			Config:    tlsCfg,
		}
		conn, err = tlsDialer.DialContext(ctx, "tcp", addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("smtp dial %s: %s", addr, scrubSecret(err.Error(), cfg.Password))
	}

	deadline := time.Now().Add(defaultSMTPTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	_ = conn.SetDeadline(deadline)

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("smtp client init: %s", scrubSecret(err.Error(), cfg.Password))
	}
	defer func() {
		_ = client.Close()
	}()

	if err := client.Hello("edgelink.local"); err != nil {
		return fmt.Errorf("smtp HELO/EHLO: %s", scrubSecret(err.Error(), cfg.Password))
	}

	if tlsMode == "starttls" || tlsMode == "auto" {
		ok, _ := client.Extension("STARTTLS")
		if ok {
			if err := client.StartTLS(tlsCfg); err != nil {
				return fmt.Errorf("smtp STARTTLS: %s", scrubSecret(err.Error(), cfg.Password))
			}
		} else if tlsMode == "starttls" {
			return fmt.Errorf("smtp server %s does not advertise STARTTLS", addr)
		}
	}

	if cfg.Username != "" || cfg.Password != "" {
		if ok, _ := client.Extension("AUTH"); !ok {
			return fmt.Errorf("smtp server %s does not advertise AUTH", addr)
		}
		auth := smtp.PlainAuth("", cfg.Username, cfg.Password, host)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("smtp AUTH: %s", scrubSecret(err.Error(), cfg.Password))
		}
	}

	if err := client.Mail(from); err != nil {
		return fmt.Errorf("smtp MAIL FROM: %s", scrubSecret(err.Error(), cfg.Password))
	}
	for _, rcpt := range rcpts {
		if err := client.Rcpt(rcpt); err != nil {
			return fmt.Errorf("smtp RCPT TO %s: %s", rcpt, scrubSecret(err.Error(), cfg.Password))
		}
	}

	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("smtp DATA: %s", scrubSecret(err.Error(), cfg.Password))
	}

	msg := buildRFC5322Message(from, rcpts, payload)
	if _, err := w.Write([]byte(msg)); err != nil {
		_ = w.Close()
		return fmt.Errorf("smtp write body: %s", scrubSecret(err.Error(), cfg.Password))
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("smtp close body: %s", scrubSecret(err.Error(), cfg.Password))
	}
	if err := client.Quit(); err != nil {
		return fmt.Errorf("smtp QUIT: %s", scrubSecret(err.Error(), cfg.Password))
	}
	return nil
}

func buildRFC5322Message(from string, to []string, p AlertPayload) string {
	subject := sanitizeHeaderValue(fmt.Sprintf("[EdgeLink][%s] %s", strings.ToUpper(strings.TrimSpace(p.Severity)), strings.TrimSpace(p.Title)))
	if subject == "" {
		subject = "[EdgeLink] Alert"
	}
	ts := p.Timestamp
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	var body strings.Builder
	fmt.Fprintf(&body, "Title: %s\n", strings.TrimSpace(p.Title))
	if strings.TrimSpace(p.EventType) != "" {
		fmt.Fprintf(&body, "Event: %s\n", p.EventType)
	}
	if strings.TrimSpace(p.Severity) != "" {
		fmt.Fprintf(&body, "Severity: %s\n", p.Severity)
	}
	fmt.Fprintf(&body, "Timestamp: %s\n\n", ts.UTC().Format(time.RFC3339))
	if strings.TrimSpace(p.Message) != "" {
		body.WriteString(strings.TrimSpace(p.Message))
		body.WriteByte('\n')
	}

	normalizedBody := strings.ReplaceAll(body.String(), "\r\n", "\n")
	normalizedBody = strings.ReplaceAll(normalizedBody, "\r", "\n")
	normalizedBody = strings.ReplaceAll(normalizedBody, "\n", "\r\n")

	var msg strings.Builder
	fmt.Fprintf(&msg, "From: %s\r\n", from)
	fmt.Fprintf(&msg, "To: %s\r\n", strings.Join(to, ", "))
	fmt.Fprintf(&msg, "Subject: %s\r\n", subject)
	fmt.Fprintf(&msg, "Date: %s\r\n", ts.UTC().Format(time.RFC1123Z))
	msg.WriteString("MIME-Version: 1.0\r\n")
	msg.WriteString("Content-Type: text/plain; charset=UTF-8\r\n")
	msg.WriteString("\r\n")
	msg.WriteString(normalizedBody)
	return msg.String()
}

func sanitizeHeaderValue(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\x00", "")
	return strings.TrimSpace(s)
}

func cloneHTTPClientWithTimeout(base *http.Client, timeout time.Duration) *http.Client {
	if base == nil {
		return &http.Client{Timeout: timeout}
	}
	cp := *base
	if timeout > 0 {
		cp.Timeout = timeout
	}
	return &cp
}
