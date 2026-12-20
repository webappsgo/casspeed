//go:build windows

package main

import (
	"context"
	"fmt"
	"os/exec"
	"time"
)

func configureServiceRecovery() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	output, err := exec.CommandContext(ctx, "sc.exe", "failure", "casspeed-agent", "reset=", "86400", "actions=", "restart/5000/restart/5000/restart/5000").CombinedOutput()
	if err != nil {
		return fmt.Errorf("configure Windows service recovery: %w: %s", err, string(output))
	}
	return nil
}
