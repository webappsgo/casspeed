package main

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"github.com/casapps/casspeed/src/logging"
)

func newAgentLogger(c runtimeConfig, logDir string, console io.Writer) (*slog.Logger, error) {
	path := c.Logging.File
	if path == "" {
		path = filepath.Join(logDir, "agent.log")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	file, err := logging.NewRotationWriter(path, logging.RotationOptions{Rotate: c.Logging.Rotate, Keep: c.Logging.Keep})
	if err != nil {
		return nil, err
	}
	level := slog.LevelInfo
	switch strings.ToLower(c.Logging.Level) {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	return slog.New(slog.NewTextHandler(io.MultiWriter(file, console), &slog.HandlerOptions{Level: level})), nil
}
