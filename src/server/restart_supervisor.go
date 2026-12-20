package server

import "os"

func detectRestartSupervisor() bool {
	if os.Getenv("INVOCATION_ID") != "" || os.Getenv("LAUNCH_JOBKEY_LABEL") != "" {
		return true
	}
	return platformRestartSupervisor()
}
