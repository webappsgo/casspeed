package signal

import (
	"context"
	"os"
)

type Handlers struct {
	ReopenLogs func()
	DumpStatus func()
}

type Controller struct {
	Context context.Context
	Stop    func()
}

type processSignal uint8

const (
	shutdownSignal processSignal = iota + 1
	reopenLogsSignal
	dumpStatusSignal
)

func newController(ctx context.Context, signals <-chan os.Signal, stop func(), handlers Handlers, classifySignal func(os.Signal) processSignal) Controller {
	child, cancel := context.WithCancel(ctx)
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for {
			select {
			case <-child.Done():
				return
			case received, ok := <-signals:
				if !ok {
					return
				}
				switch classifySignal(received) {
				case shutdownSignal:
					cancel()
				case reopenLogsSignal:
					if handlers.ReopenLogs != nil {
						handlers.ReopenLogs()
					}
				case dumpStatusSignal:
					if handlers.DumpStatus != nil {
						handlers.DumpStatus()
					}
				}
			}
		}
	}()
	return Controller{Context: child, Stop: func() {
		cancel()
		stop()
		<-finished
	}}
}
