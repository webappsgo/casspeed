package app

import (
	"context"
	"fmt"
	"log"
	"net"
	"path/filepath"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/server"
)

func serveWithConfigWatcher(ctx context.Context, srv *server.Server, configDir string, httpListener, httpsListener net.Listener, ready chan<- struct{}) error {
	watcher, err := config.Watch(filepath.Join(configDir, "server.yml"), func(next *config.Config) {
		if err := next.Validate(); err != nil {
			log.Printf("config.reload_rejected: configuration validation failed; keeping active configuration")
			return
		}
		restartRequired, reloadErr := srv.ApplyWatchedConfig(next)
		if reloadErr != nil {
			log.Printf("WARN: configuration reload could not be fully applied: %v", reloadErr)
		}
		if len(restartRequired) != 0 {
			log.Printf("Restart required for configuration settings: %v", restartRequired)
		}
	}, srv.DataDir)
	if err != nil {
		if httpListener != nil {
			_ = httpListener.Close()
		}
		if httpsListener != nil {
			_ = httpsListener.Close()
		}
		_ = srv.Shutdown()
		return fmt.Errorf("start configuration file watcher: %w", err)
	} else {
		defer func() {
			if closeErr := watcher.Close(); closeErr != nil {
				log.Printf("WARN: close configuration watcher: %v", closeErr)
			}
		}()
	}
	syncContext, stopSync := context.WithCancel(ctx)
	defer stopSync()
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-syncContext.Done():
				return
			case now := <-ticker.C:
				if err := srv.ReconcileSharedConfig(syncContext, now.UTC()); err != nil {
					log.Printf("WARN: shared configuration synchronization is degraded")
				}
				if err := srv.ReconcileSharedSecrets(syncContext); err != nil {
					log.Printf("WARN: shared secrets synchronization is degraded: %v", err)
				}
			}
		}
	}()
	if httpsListener != nil || httpListener == nil {
		return srv.ServeListeners(ctx, httpListener, httpsListener, ready)
	}
	return srv.Serve(ctx, httpListener, ready)
}
