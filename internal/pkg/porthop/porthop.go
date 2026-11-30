package porthop

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Range represents an inclusive UDP port interval [Start, End].
type Range struct {
	Start int `json:"start"`
	End   int `json:"end"`
}

// Parse parses comma-separated port specs (e.g., "20000-40000", "20000:30000,40000", "8443").
// Empty or whitespace-only input returns (nil, nil).
func Parse(spec string) ([]Range, error) {
	trimmed := strings.TrimSpace(spec)
	if trimmed == "" {
		return nil, nil
	}

	parts := strings.Split(trimmed, ",")
	ranges := make([]Range, 0, len(parts))
	for _, raw := range parts {
		token := strings.TrimSpace(raw)
		if token == "" {
			return nil, fmt.Errorf("porthop: empty segment in %q", spec)
		}

		r, err := parseSingleToken(token)
		if err != nil {
			return nil, err
		}
		ranges = append(ranges, r)
	}
	return ranges, nil
}

func parseSingleToken(token string) (Range, error) {
	sep := ""
	switch {
	case strings.Contains(token, "-"):
		sep = "-"
	case strings.Contains(token, ":"):
		sep = ":"
	}

	if sep == "" {
		p, err := parsePort(token)
		if err != nil {
			return Range{}, fmt.Errorf("porthop: invalid port %q: %w", token, err)
		}
		return Range{Start: p, End: p}, nil
	}

	halves := strings.Split(token, sep)
	if len(halves) != 2 {
		return Range{}, fmt.Errorf("porthop: invalid range %q", token)
	}
	start, err := parsePort(strings.TrimSpace(halves[0]))
	if err != nil {
		return Range{}, fmt.Errorf("porthop: invalid range start in %q: %w", token, err)
	}
	end, err := parsePort(strings.TrimSpace(halves[1]))
	if err != nil {
		return Range{}, fmt.Errorf("porthop: invalid range end in %q: %w", token, err)
	}
	if start > end {
		return Range{}, fmt.Errorf("porthop: range start %d exceeds end %d in %q", start, end, token)
	}
	return Range{Start: start, End: end}, nil
}

func parsePort(s string) (int, error) {
	if s == "" {
		return 0, fmt.Errorf("empty port")
	}
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("port %q must be between 1 and 65535", s)
	}
	return p, nil
}

// FormatDash formats ranges as dash-separated tokens joined by commas (Clash/URI style).
func FormatDash(ranges []Range) string {
	if len(ranges) == 0 {
		return ""
	}
	parts := make([]string, 0, len(ranges))
	for _, r := range ranges {
		if r.Start == r.End {
			parts = append(parts, strconv.Itoa(r.Start))
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", r.Start, r.End))
		}
	}
	return strings.Join(parts, ",")
}

// FormatSingBox formats ranges as colon-separated "start:end" strings required by sing-box server_ports.
func FormatSingBox(ranges []Range) []string {
	if len(ranges) == 0 {
		return nil
	}
	out := make([]string, 0, len(ranges))
	for _, r := range ranges {
		out = append(out, fmt.Sprintf("%d:%d", r.Start, r.End))
	}
	return out
}

// ParseHopIntervalSec parses an integer, float, json.Number, or duration string (e.g. 30, "30", "30s", "1m").
// Empty/nil returns 0 (disabled/default). Non-zero intervals below 5 seconds are rejected.
func ParseHopIntervalSec(raw any) (int, error) {
	if raw == nil {
		return 0, nil
	}
	var sec int
	switch v := raw.(type) {
	case int:
		sec = v
	case int64:
		sec = int(v)
	case float64:
		if float64(int(v)) != v {
			return 0, fmt.Errorf("porthop: hop_interval must be whole seconds, got %v", v)
		}
		sec = int(v)
	case json.Number:
		i, err := strconv.Atoi(v.String())
		if err != nil {
			return 0, fmt.Errorf("porthop: invalid hop_interval %q: %w", v.String(), err)
		}
		sec = i
	case string:
		s := strings.TrimSpace(v)
		if s == "" {
			return 0, nil
		}
		if i, err := strconv.Atoi(s); err == nil {
			sec = i
		} else if d, err := time.ParseDuration(s); err == nil {
			if d < 0 || d%time.Second != 0 {
				return 0, fmt.Errorf("porthop: hop_interval %q must be non-negative whole seconds", s)
			}
			sec = int(d / time.Second)
		} else {
			return 0, fmt.Errorf("porthop: invalid hop_interval %q", s)
		}
	default:
		return 0, fmt.Errorf("porthop: unsupported hop_interval type %T", raw)
	}

	if sec < 0 {
		return 0, fmt.Errorf("porthop: hop_interval must not be negative (%d)", sec)
	}
	if sec == 0 {
		return 0, nil
	}
	if sec < 5 {
		return 0, fmt.Errorf("porthop: hop_interval %ds is too short (minimum 5s)", sec)
	}
	return sec, nil
}
