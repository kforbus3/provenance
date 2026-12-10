// Package telemetry provides structured logging and tracing setup.
package telemetry

import (
	"log/slog"
	"os"
	"strings"
)

// level is shared by every logger NewLogger builds, so SetLevel changes the
// level of a running process (Settings → Maintenance → Log level).
var level slog.LevelVar

func parseLevel(s string) slog.Level {
	switch strings.ToLower(s) {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// SetLevel changes the level of every logger NewLogger has built.
func SetLevel(s string) { level.Set(parseLevel(s)) }

// NewLogger builds a slog.Logger from level and format settings.
func NewLogger(lvl, format string) *slog.Logger {
	level.Set(parseLevel(lvl))
	opts := &slog.HandlerOptions{Level: &level}
	var h slog.Handler
	if strings.ToLower(format) == "text" {
		h = slog.NewTextHandler(os.Stdout, opts)
	} else {
		h = slog.NewJSONHandler(os.Stdout, opts)
	}
	return slog.New(h)
}
