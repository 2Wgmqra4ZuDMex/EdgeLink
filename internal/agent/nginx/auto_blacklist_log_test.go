package nginx

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"edgelink/internal/pkg/protocol"
)

func TestAutoBlacklistLogCountsOnlyBoundSensitive444(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 30, 0, 0, time.UTC)
	since := now.Add(-5 * time.Minute)
	line := func(ip, path string, status int, at time.Time) string {
		return fmt.Sprintf("%s - - [%s] \"GET %s HTTP/1.1\" %d 0 \"-\" \"local-test\"\n", ip, at.Format("02/Jan/2006:15:04:05 -0700"), path, status)
	}
	var log strings.Builder
	log.WriteString(line("192.0.2.2", "/.git", 444, since.Add(-time.Second)))
	for _, request := range []struct {
		ip, path string
		status   int
	}{
		{"192.0.2.2", "/.env?x=1", 444}, {"::ffff:192.0.2.2", "/.env?x=2", 444},
		{"192.0.2.2", "/.%67it/config", 444}, {"192.0.2.2", "/ok", 444}, {"192.0.2.2", "/.htaccess", 403},
		{"192.0.2.3", "/wp-login.php", 444}, {"192.0.2.3", "/wp-admin/", 444},
	} {
		log.WriteString(line(request.ip, request.path, request.status, since))
	}
	data := []byte(log.String())
	want := []protocol.NginxAutoBlacklistLogCount{
		{IP: "192.0.2.2", Classes: map[string]int{"environment": 2, "git": 1}},
		{IP: "192.0.2.3", Classes: map[string]int{"wordpress": 2}},
	}
	if got := countAutoBlacklistLog(data, false, since, now); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	if got := countAutoBlacklistLog(data, true, since.Add(-time.Minute), now); got != nil {
		t.Fatalf("incomplete log window returned evidence: %+v", got)
	}
}
