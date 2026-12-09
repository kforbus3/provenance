package vulnscan

import (
	"testing"
	"time"

	"github.com/kforbus3/provenance/backend/internal/config"
)

// The scanner request timeout follows Settings: it used to be fixed into the
// HTTP client when the service was built, so a raised limit never applied.
func TestSidecarTimeoutFollowsSettings(t *testing.T) {
	cfg := &config.Config{VulnScanTimeout: 20 * time.Minute}
	s := New(nil, cfg, nil, nil, nil, nil)
	if got := s.httpClient().Timeout; got != 20*time.Minute {
		t.Fatalf("before: %v", got)
	}
	cfg.ApplyStored(map[string]string{"jobs.vuln_scan_timeout": "2h"})
	if got := s.httpClient().Timeout; got != 2*time.Hour {
		t.Fatalf("after saving 2h the client times out at %v", got)
	}
}

// The scanner is told the limit in effect, so a limit raised in Settings is not
// cut short by the scanner's own default.
func TestScanTimeoutHeaderFollowsSettings(t *testing.T) {
	cfg := &config.Config{VulnScanTimeout: 20 * time.Minute}
	s := New(nil, cfg, nil, nil, nil, nil)
	if got := s.scanTimeoutHeader(); got != "1200" {
		t.Fatalf("before: %s", got)
	}
	cfg.ApplyStored(map[string]string{"jobs.vuln_scan_timeout": "90m"})
	if got := s.scanTimeoutHeader(); got != "5400" {
		t.Fatalf("after saving 90m the scanner is told %s seconds", got)
	}
}
