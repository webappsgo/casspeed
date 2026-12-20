package signal

import (
	"context"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func TestControllerCancelsRuntimeOnInterrupt(t *testing.T) {
	signals := make(chan os.Signal, 1)
	var stopped atomic.Bool
	controller := newController(context.Background(), signals, func() { stopped.Store(true) }, Handlers{}, classify)
	signals <- os.Interrupt
	select {
	case <-controller.Context.Done():
	case <-time.After(time.Second):
		t.Fatal("interrupt did not cancel the runtime context")
	}
	controller.Stop()
	if !stopped.Load() {
		t.Fatal("signal subscription was not stopped")
	}
}

func TestControllerRunsDiagnosticCallbacks(t *testing.T) {
	signals := make(chan os.Signal, 2)
	reopened := make(chan struct{}, 1)
	dumped := make(chan struct{}, 1)
	controller := newController(context.Background(), signals, func() {}, Handlers{
		ReopenLogs: func() { reopened <- struct{}{} },
		DumpStatus: func() { dumped <- struct{}{} },
	}, func(received os.Signal) processSignal {
		switch received.String() {
		case "reopen":
			return reopenLogsSignal
		case "dump":
			return dumpStatusSignal
		default:
			return 0
		}
	})
	defer controller.Stop()
	signals <- diagnosticSignal(reopenLogsSignal)
	signals <- diagnosticSignal(dumpStatusSignal)
	for name, result := range map[string]<-chan struct{}{"reopen logs": reopened, "dump status": dumped} {
		select {
		case <-result:
		case <-time.After(time.Second):
			t.Fatalf("%s callback was not called", name)
		}
	}
}

type testSignal string

func (s testSignal) String() string { return string(s) }
func (s testSignal) Signal()        {}

func diagnosticSignal(kind processSignal) os.Signal {
	switch kind {
	case reopenLogsSignal:
		return testSignal("reopen")
	case dumpStatusSignal:
		return testSignal("dump")
	default:
		return testSignal("unknown")
	}
}
