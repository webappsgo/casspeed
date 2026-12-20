package server

import (
	"context"
	"strings"
	"testing"

	"github.com/casapps/casspeed/src/config"
)

func TestScheduledBackupsReportStartupProbeFailure(t *testing.T) {
	const detail = `backup directory "/srv/backups" is not writable by service user "casspeed" (owner root, mode -rwxr-xr-x): permission denied`
	server := &Server{Config: config.Default()}
	server.Config.Runtime.BackupProbeError = detail
	for _, run := range []struct {
		name string
		hand func(context.Context) error
	}{
		{name: "daily", hand: server.runScheduledDailyBackup},
		{name: "hourly", hand: server.runScheduledHourlyBackup},
	} {
		t.Run(run.name, func(t *testing.T) {
			err := run.hand(context.Background())
			if err == nil || !strings.Contains(err.Error(), detail) {
				t.Fatalf("backup error = %v, want the startup probe detail %q", err, detail)
			}
		})
	}
}
