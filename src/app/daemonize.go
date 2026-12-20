package app

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

const daemonChildEnvironment = "_DAEMON_CHILD"

var errDaemonChildLaunch = errors.New("daemon child process could not be started")

func maybeDaemonize(requested, inContainer, isChild bool, launch func() error) (bool, error) {
	if !requested || inContainer || isChild {
		return false, nil
	}
	if launch == nil {
		return false, errDaemonChildLaunch
	}
	if err := launch(); err != nil {
		return false, fmt.Errorf("%w: %w", errDaemonChildLaunch, err)
	}
	return true, nil
}

func daemonChildEnvironmentValues(environment []string) []string {
	filtered := make([]string, 0, len(environment)+1)
	for _, value := range environment {
		if strings.HasPrefix(value, daemonChildEnvironment+"=") {
			continue
		}
		filtered = append(filtered, value)
	}
	return append(filtered, daemonChildEnvironment+"=1")
}

func startDetachedProcess() error {
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate server executable: %w", err)
	}
	return startDetachedExecutable(executable, os.Args, daemonChildEnvironmentValues(os.Environ()))
}
