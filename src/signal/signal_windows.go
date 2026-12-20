//go:build windows

package signal

import (
	"context"
	"os"
	osignal "os/signal"
)

func Notify(ctx context.Context, handlers Handlers) Controller {
	if ctx == nil {
		ctx = context.Background()
	}
	signals := make(chan os.Signal, 1)
	osignal.Notify(signals, os.Interrupt)
	return newController(ctx, signals, func() { osignal.Stop(signals) }, handlers, classify)
}

func classify(received os.Signal) processSignal {
	if received == os.Interrupt {
		return shutdownSignal
	}
	return 0
}
