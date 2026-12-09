package telemetry

import (
	"context"
	"log/slog"
	"testing"
)

// The level saved in Settings reaches loggers already built: SetLevel changes the
// shared level every NewLogger handler reads.
func TestSetLevelChangesARunningLogger(t *testing.T) {
	log := NewLogger("info", "json")
	if log.Enabled(context.Background(), slog.LevelDebug) {
		t.Fatal("debug enabled at info")
	}
	SetLevel("debug")
	if !log.Enabled(context.Background(), slog.LevelDebug) {
		t.Fatal("SetLevel(debug) did not reach a logger built earlier")
	}
	SetLevel("error")
	if log.Enabled(context.Background(), slog.LevelWarn) {
		t.Fatal("SetLevel(error) did not raise the level")
	}
	SetLevel("info")
}
