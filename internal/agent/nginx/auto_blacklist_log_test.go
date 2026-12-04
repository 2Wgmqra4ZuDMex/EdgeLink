package nginx

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"edgelink/internal/pkg/protocol"
)

func TestAutoBlacklistLogKeepsMatchesOnBusySite(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 30, 0, 0, time.UTC)
	stamp := now.Add(-time.Minute).Format("02/Jan/2006:15:04:05 -0700")
	line := func(path string, status int) string {
		return fmt.Sprintf("192.0.2.9 - - [%s] \"GET %s HTTP/1.1\" %d 0 \"-\" \"local-test\"\n", stamp, path, status)
	}
	data := []byte(strings.Repeat(line("/regular", 200), MaxAccessLogLinesCap) +
		strings.Repeat(line("/.env", 444), 5) + strings.Repeat(line("/.git/config", 444), 5))
	got := countAutoBlacklistLog(data, now.Add(-time.Hour), now)
	want := []protocol.NginxAutoBlacklistLogCount{{IP: "192.0.2.9", Requests: 10, PathClasses: 2}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("busy site discarded valid matches: got %+v, want %+v", got, want)
	}
}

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
		{IP: "192.0.2.2", Requests: 3, PathClasses: 2},
		{IP: "192.0.2.3", Requests: 2, PathClasses: 1},
	}
	if got := countAutoBlacklistLog(data, since, now); !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}
