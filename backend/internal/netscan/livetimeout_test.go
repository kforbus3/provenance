package netscan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/kforbus3/provenance/backend/internal/config"
)

// Same for the network scanner: the per-request bound is read per request.
func TestSidecarTimeoutFollowsSettings(t *testing.T) {
	cfg := &config.Config{NetScanTimeout: 12 * time.Hour}
	s := New(nil, cfg, nil, nil, nil, nil)
	if got := s.sc.httpClient().Timeout; got != 12*time.Hour {
		t.Fatalf("before: %v", got)
	}
	cfg.ApplyStored(map[string]string{"jobs.netscan_timeout": "30h"})
	if got := s.sc.httpClient().Timeout; got != 30*time.Hour {
		t.Fatalf("after saving 30h the client times out at %v", got)
	}
}

// Every sidecar call goes through the per-request client. The health check used
// the old fixed client directly and, once that stopped being built, dereferenced
// nil: every network scan's overlay check would have panicked.
func TestHealthUsesThePerRequestClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true,"overlay":"ok","templates":true}`))
	}))
	defer srv.Close()
	cfg := &config.Config{NetScanURL: srv.URL, NetScanToken: "t", NetScanTimeout: time.Hour}
	s := New(nil, cfg, nil, nil, nil, nil)
	h, err := s.sc.health(context.Background())
	if err != nil || !h.OK || h.Overlay != "ok" {
		t.Fatalf("health: %+v %v", h, err)
	}
}
