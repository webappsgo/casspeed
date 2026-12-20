//go:build !windows

package signal

import (
	"context"
	"os"
	osignal "os/signal"
	"runtime"
	"syscall"
)

func Notify(ctx context.Context, handlers Handlers) Controller {
	if ctx == nil {
		ctx = context.Background()
	}
	signals := make(chan os.Signal, 1)
	osignal.Ignore(syscall.SIGHUP)
	watched := []os.Signal{syscall.SIGTERM, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGUSR1, syscall.SIGUSR2}
	if runtime.GOOS == "linux" {
		watched = append(watched, syscall.Signal(37))
	}
	osignal.Notify(signals, watched...)
	return newController(ctx, signals, func() {
		osignal.Stop(signals)
	}, handlers, classify)
}

func classify(received os.Signal) processSignal {
	switch received {
	case syscall.SIGTERM, syscall.SIGINT, syscall.SIGQUIT:
		return shutdownSignal
	case syscall.SIGUSR1:
		return reopenLogsSignal
	case syscall.SIGUSR2:
		return dumpStatusSignal
	case syscall.Signal(37):
		if runtime.GOOS == "linux" {
			return shutdownSignal
		}
	}
	return 0
}
