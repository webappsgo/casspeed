//go:build windows

package main

import (
	"context"
	"fmt"
	"os"

	"golang.org/x/sys/windows/svc"
)

const windowsServiceName = "casspeed"

type windowsServerService struct {
	args []string
	run  func(context.Context, []string) int
}

func runWindowsService(args []string) (bool, int) {
	isService, err := svc.IsWindowsService()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error detecting Windows service context: %v\n", err)
		return true, 1
	}
	if !isService {
		return false, 0
	}
	if err := svc.Run(windowsServiceName, &windowsServerService{args: args}); err != nil {
		fmt.Fprintf(os.Stderr, "Error running Windows service: %v\n", err)
		return true, 1
	}
	return true, 0
}

func (service *windowsServerService) Execute(_ []string, requests <-chan svc.ChangeRequest, statuses chan<- svc.Status) (bool, uint32) {
	statuses <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	run := service.run
	if run == nil {
		run = runCLIContext
	}
	go func() {
		done <- run(ctx, service.args)
	}()
	statuses <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case request := <-requests:
			switch request.Cmd {
			case svc.Interrogate:
				statuses <- request.CurrentStatus
			case svc.Stop, svc.Shutdown:
				statuses <- svc.Status{State: svc.StopPending}
				cancel()
				code := <-done
				return code != 0, uint32(code)
			}
		case code := <-done:
			return code != 0, uint32(code)
		}
	}
}
