package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/casapps/casspeed/src/config"
	"github.com/casapps/casspeed/src/scheduler"
	"github.com/casapps/casspeed/src/securitydata"
	"github.com/casapps/casspeed/src/server/store"
	serviceManager "github.com/casapps/casspeed/src/svcmgr"
	"github.com/casapps/casspeed/src/tor"
	"github.com/casapps/casspeed/src/update"
)

type scheduledUpdateChecker interface {
	CheckForUpdatesForChannelContext(context.Context, string, int, bool, time.Time) (*update.Release, error)
}

type scheduledUpdateStager interface {
	StageUpdate(context.Context, *update.Release, string) error
}

var newScheduledUpdateChecker = func(cfg *update.Config) scheduledUpdateChecker {
	return update.NewService(cfg)
}

var scheduledUpdateStartedElevated = serviceManager.StartedElevated

var notifyScheduledUpdateAvailable = func(s *Server, ctx context.Context, message, link string) error {
	return s.NotifyAdminEvent(ctx, "update_available", "info", "Update available", message, link)
}

type schedulerOperationalState struct {
	mu                  sync.Mutex
	databaseFailures    int
	databaseFirstFailed time.Time
	databaseNotifiedAt  time.Time
	diskNotifiedAt      map[string]time.Time
	diskActive          map[string]bool
}

var schedulerOperationalStates sync.Map

func operationalStateFor(s *Server) *schedulerOperationalState {
	state, _ := schedulerOperationalStates.LoadOrStore(s, &schedulerOperationalState{
		diskNotifiedAt: make(map[string]time.Time),
		diskActive:     make(map[string]bool),
	})
	return state.(*schedulerOperationalState)
}

func (s *Server) initializeScheduler(timezone string) error {
	refreshPublicIPAddresses()
	timezone = resolveSchedulerTimezone(timezone, time.LoadLocation, func(message string) {
		if s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Print(message)
		}
	})
	instance, err := scheduler.New(timezone)
	if err != nil {
		return err
	}
	if s.Logger != nil {
		instance.SetLogger(s.Logger.Scheduler)
	}
	catchUpWindow := s.Config.Server.Scheduler.CatchUpWindow
	if catchUpWindow == "" {
		catchUpWindow = "1h"
	}
	window, err := time.ParseDuration(catchUpWindow)
	if err != nil || window < 0 {
		if s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("invalid server.scheduler.catch_up_window %q; using 1h", catchUpWindow)
		}
		window = time.Hour
	}
	if err := instance.SetCatchUpWindow(window); err != nil {
		instance.Stop()
		return err
	}
	if s.SchedulerStore != nil {
		if err := instance.SetPersistence(context.Background(), s.SchedulerStore); err != nil {
			instance.Stop()
			return fmt.Errorf("configuring scheduler persistence: %w", err)
		}
	}
	clusterMode := false
	if shared, ok := s.Store.(store.SharedClusterNodeStore); ok && shared.IsSharedClusterStore() {
		clusterMode = true
		nodeID := strings.TrimSpace(s.Config.Server.Cluster.NodeID)
		if !validClusterNodeID(nodeID) {
			hostname, err := os.Hostname()
			if err != nil {
				instance.Stop()
				return fmt.Errorf("resolving local cluster node ID: %w", err)
			}
			if strings.TrimSpace(hostname) == "" {
				instance.Stop()
				return fmt.Errorf("resolving local cluster node ID: hostname is empty")
			}
			nodeID, err = defaultClusterNodeID(strings.ToLower(hostname))
			if err != nil {
				instance.Stop()
				return fmt.Errorf("deriving local cluster node ID: %w", err)
			}
		}
		if err := instance.SetClusterExecution(true, nodeID); err != nil {
			instance.Stop()
			return err
		}
	}
	s.Scheduler = instance
	if err := s.recoverCookieSigningKeyRotationAudit(context.Background()); err != nil {
		instance.Stop()
		return fmt.Errorf("recovering cookie signing-key rotation audit: %w", err)
	}
	instance.SetRunObserver(func(record scheduler.RunRecord) {
		if record.Status != "failed" || record.TaskID == "webhook_delivery_worker" || record.TaskID == "database_check" {
			return
		}
		adminURL := "/server/" + configuredAdminPath(s.Config) + "/scheduler/" + record.TaskID
		_ = s.NotifyAdminEvent(context.Background(), "scheduler_error", "error", "Scheduled task failed", "The scheduled task "+record.TaskID+" failed. Review its run history for details.", adminURL)
	})
	tasks := []*scheduler.Task{
		s.configuredSchedulerTask("cookie_key_rotation", "Rotate the cookie signing key", "20 3 * * *", s.runScheduledCookieSigningKeyRotation),
		s.configuredSchedulerTask("session_cleanup", "Session and anonymous result cleanup", "*/15 * * * *", s.cleanupSessions),
		s.configuredSchedulerTask("token_cleanup", "Token and CAPTCHA cleanup", "*/15 * * * *", s.cleanupTokens),
		s.configuredSchedulerTask("privacy_request_worker", "Process privacy export and deletion requests", "*/1 * * * *", s.processPrivacyRequests),
		s.configuredSchedulerTask("breach_notification_worker", "Deliver queued breach notifications", "*/1 * * * *", s.processBreachNotifications),
		s.configuredSchedulerTask("compliance_report_worker", "Generate queued compliance reports", "*/1 * * * *", s.processComplianceReportQueue),
		s.configuredSchedulerTask("webhook_delivery_worker", "Deliver configured webhook notifications", "*/1 * * * *", s.processWebhookDeliveries),
		s.configuredSchedulerTask("learned_origins_cleanup", "Expire trusted-proxy learned origins", "0 3 * * *", s.cleanupLearnedOrigins),
		s.configuredSchedulerTask("privacy_request_cleanup", "Expire privacy exports and request history", "45 3 * * *", s.cleanupUserPrivacyRequests),
		s.configuredSchedulerTask("public_ip_refresh", "Refresh interface addresses used in public URLs", "@every 12h", s.refreshPublicIPTask),
		s.configuredSchedulerTask("database_check", "Probe database read and write availability", "@every 1m", s.runScheduledDatabaseCheck),
		s.configuredSchedulerTask("disk_check", "Check application volume capacity", "@every 5m", s.runScheduledDiskCheck),
		s.configuredSchedulerTask("log_rotation", "Rotate and discard expired log files", "0 0 * * *", s.rotateLogs),
		s.configuredSchedulerTask("ip_block_cleanup", "Expire network IP blocks", "@every 1m", s.cleanupExpiredIPBlocks),
		s.configuredSchedulerTask("security_cleanup", "Security report and key cleanup", "30 3 * * *", s.cleanupSecurityData),
		s.configuredSchedulerTask("database_integrity_check", "Check database integrity", "0 4 * * *", s.runScheduledDatabaseIntegrityCheck),
		s.configuredSchedulerTask("keyserver_retry", "Retry project public-key publication", "@every 15m", s.retryKeyserverPublication),
		s.configuredSchedulerTask("update_check", "Check for eligible server updates", "0 6 * * *", s.runScheduledUpdateCheck),
		s.configuredSchedulerTask("backup_daily", "Create and verify daily backups", "0 2 * * *", s.runScheduledDailyBackup),
		s.configuredSchedulerTask("backup_hourly", "Create and verify hourly incremental backup", "@hourly", s.runScheduledHourlyBackup),
		s.configuredSchedulerTask("blocklist_update", "Update security blocklists", "0 4 * * *", s.updateScheduledBlocklists),
		s.configuredSchedulerTask("geoip_update", "Update GeoIP databases", "0 3 * * 0", s.updateScheduledGeoIP),
		s.configuredSchedulerTask("cve_update", "Update NVD and Trivy vulnerability databases", "0 5 * * *", s.updateScheduledCVEDatabases),
		s.configuredSchedulerTask("ssl_renewal", "Renew managed SSL certificate and notify on expiry", "0 3 * * *", s.runScheduledSSLRenewalAndReminders),
		s.configuredSchedulerTask("health_probe", "Refresh cached health probes", "@every 30s", s.runScheduledHealthProbeRefresh),
		s.configuredSchedulerTask("healthcheck_self", "Verify server health", "@every 5m", s.runScheduledHealthCheck),
	}
	if s.Config != nil && s.Config.Server.Auth.SAML.Enabled {
		for _, provider := range s.Config.Server.Auth.SAML.Providers {
			if provider.Enabled {
				tasks = append(tasks, s.configuredSchedulerTask("saml_cert_rotation", "Rotate expiring SAML service-provider certificates", "30 3 * * *", s.rotateExpiringSAMLProviderCertificates))
				break
			}
		}
	}
	if agentComponentEnabled {
		tasks = append(tasks, s.configuredSchedulerTask("agent_cleanup", "Remove agents whose credentials were revoked", "0 4 * * *", s.cleanupOrphanedAgents))
		tasks = append(tasks, s.configuredSchedulerTask("agent_status", "Notify owners when agent connections change", "@every 1m", s.notifyStaleAgents))
	}
	if tor.CheckTorAvailable() {
		tasks = append(tasks, s.configuredSchedulerTask("tor_health", "Check and recover Tor", "@every 10m", s.runScheduledTorHealthCheck))
	}
	if s.Config != nil && s.Config.Server.I2P.Enabled {
		tasks = append(tasks, s.configuredSchedulerTask("i2p_health", "Check and recover I2P", "@every 10m", s.runScheduledI2PHealthCheck))
	}
	if clusterMode {
		tasks = append(tasks, s.configuredSchedulerTask("cluster_heartbeat", "Publish shared cluster node health", "@every 30s", s.sendClusterHeartbeat))
		tasks = append(tasks, s.configuredSchedulerTask("cluster_secret_sync", "Reconcile shared cluster secrets", "@every 30s", s.runScheduledClusterSecretSync))
		tasks = append(tasks, s.configuredSchedulerTask("cluster_prune", "Remove expired cluster nodes", "@every 1m", s.pruneClusterNodes))
		tasks = append(tasks, s.configuredSchedulerTask("cluster_update_rollout", "Coordinate sequential cluster updates", "@every 30s", s.processClusterUpdateRollout))
	}
	for _, task := range tasks {
		if err := instance.AddTask(task); err != nil {
			instance.Stop()
			return fmt.Errorf("register %s task: %w", task.ID, err)
		}
	}
	go s.updateMissingBlocklists()
	go s.updateMissingGeoIPDatabases()
	go s.updateMissingSecurityDatabases()
	if s.Logger != nil && s.Logger.Scheduler != nil {
		taskIDs := make([]string, 0, len(tasks))
		for _, task := range tasks {
			taskIDs = append(taskIDs, task.ID)
		}
		s.Logger.Scheduler.Printf("INFO: scheduler registered tasks: %s", strings.Join(taskIDs, ", "))
	}
	return nil
}

func (s *Server) runScheduledCookieSigningKeyRotation(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.Store == nil {
		return s.warnCookieSigningKeyRotation("application secret store is unavailable")
	}
	if s.Config != nil && s.Config.Runtime.ConfigDegraded || s.clusterSecretsDegraded.Load() {
		return nil
	}
	if shared, ok := s.Store.(store.SharedClusterNodeStore); ok && shared.IsSharedClusterStore() {
		nodes, err := shared.ListClusterNodes(ctx, time.Now().UTC())
		if err != nil {
			return s.warnCookieSigningKeyRotation("cluster health is unavailable")
		}
		for _, node := range nodes {
			if node.Status == "degraded" {
				return nil
			}
		}
	}
	secretStore, ok := s.Store.(interface {
		GetOrCreateAppSecret(context.Context, string) ([]byte, error)
	})
	if !ok {
		return s.warnCookieSigningKeyRotation("application secret storage is unavailable")
	}
	if _, err := secretStore.GetOrCreateAppSecret(ctx, "cookie_signing_key"); err != nil {
		return s.warnCookieSigningKeyRotation("read cookie signing key")
	}
	rotationStore, ok := s.Store.(store.CookieSigningKeyRotationStore)
	if !ok {
		return s.warnCookieSigningKeyRotation("cookie signing-key rotation storage is unavailable")
	}
	result, err := rotationStore.RotateCookieSigningKeyIfDue(ctx, time.Now().UTC())
	if err != nil {
		return s.warnCookieSigningKeyRotation("rotate cookie signing key: " + err.Error())
	}
	if result.InvalidUpdatedAt {
		if s.Logger != nil && s.Logger.Server != nil {
			s.Logger.Server.Printf("WARN: cookie signing-key row has unparseable updated_at value %q; rotating it", result.UpdatedAtValue)
		}
	}
	if result.Rotated {
		if err := s.finishCookieSigningKeyRotationAudit(ctx, rotationStore, false); err != nil {
			return s.warnCookieSigningKeyRotation("write cookie signing-key rotation audit event: " + err.Error())
		}
	}
	return nil
}

func (s *Server) recoverCookieSigningKeyRotationAudit(ctx context.Context) error {
	rotationStore, ok := s.Store.(store.CookieSigningKeyRotationStore)
	if !ok {
		return nil
	}
	_, found, err := rotationStore.GetCookieSigningKeyRotationAuditIntent(ctx)
	if err != nil || !found {
		return err
	}
	return s.finishCookieSigningKeyRotationAudit(ctx, rotationStore, true)
}

func (s *Server) finishCookieSigningKeyRotationAudit(ctx context.Context, rotationStore store.CookieSigningKeyRotationStore, recovered bool) error {
	intent, found, err := rotationStore.GetCookieSigningKeyRotationAuditIntent(ctx)
	if err != nil {
		return err
	}
	if !found {
		return errors.New("cookie signing-key rotation audit intent is missing")
	}
	if s.Logger == nil {
		return errors.New("cookie signing-key rotation audit logger is unavailable")
	}
	fields := map[string]interface{}{
		"actor": intent.Actor, "ip": intent.SourceIP, "reason": intent.Reason,
		"started_at": intent.StartedAt.UTC().Format(time.RFC3339Nano),
	}
	if recovered {
		fields["recovered"] = true
	}
	if err := s.Logger.AuditLogError("security.cookie_signing_key_rotated", fields); err != nil {
		return err
	}
	return rotationStore.ClearCookieSigningKeyRotationAuditIntent(ctx)
}

func (s *Server) warnCookieSigningKeyRotation(cause string) error {
	if s.Logger != nil && s.Logger.Server != nil {
		s.Logger.Server.Printf("WARN: cookie signing-key rotation failed: %s", cause)
	}
	return nil
}

func (s *Server) runScheduledDatabaseIntegrityCheck(ctx context.Context) error {
	checker, ok := s.Store.(store.DatabaseIntegrityChecker)
	if !ok {
		return nil
	}
	if err := checker.CheckDatabaseIntegrity(ctx); err != nil {
		s.enterDatabaseAnomaly("scheduled_integrity_check_failed")
		return errors.New("scheduled database integrity check failed")
	}
	return nil
}

func (s *Server) cleanupOrphanedAgents(ctx context.Context) error {
	cleaner, ok := s.Store.(store.AgentStore)
	if !ok {
		return nil
	}
	removed, err := cleaner.CleanupOrphanedManagedAgents(ctx)
	if err != nil {
		return fmt.Errorf("remove agents with revoked credentials: %w", err)
	}
	if removed > 0 && s.Logger != nil && s.Logger.Scheduler != nil {
		s.Logger.Scheduler.Printf("INFO: removed %d agent records with revoked credentials", removed)
	}
	return nil
}

func (s *Server) notifyStaleAgents(ctx context.Context) error {
	agents, ok := s.Store.(store.AgentStore)
	if !ok {
		return nil
	}
	stale, err := agents.MarkStaleManagedAgentsOffline(ctx, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("mark stale agents offline: %w", err)
	}
	for _, agent := range stale {
		s.notifyAgentConnectionContext(ctx, "en", agent, false)
	}
	return nil
}

func resolveSchedulerTimezone(configured string, loadLocation func(string) (*time.Location, error), warn func(string)) string {
	const defaultZone = "America/New_York"
	if configured == "" {
		configured = defaultZone
	}
	if _, err := loadLocation(configured); err == nil {
		return configured
	}
	if configured != defaultZone {
		if _, err := loadLocation(defaultZone); err == nil {
			if warn != nil {
				warn(fmt.Sprintf("invalid server.scheduler.timezone %q; using default %q", configured, defaultZone))
			}
			return defaultZone
		}
	}
	if warn != nil {
		if configured != defaultZone {
			warn(fmt.Sprintf("invalid server.scheduler.timezone %q; default %q could not be loaded, using UTC", configured, defaultZone))
		} else {
			warn(fmt.Sprintf("server.scheduler.timezone default %q could not be loaded; using UTC", defaultZone))
		}
	}
	return "UTC"
}

func (s *Server) runScheduledUpdateCheck(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.SchedulerStore == nil || s.Config == nil {
		return fmt.Errorf("update check persistence is unavailable")
	}
	s.configMu.RLock()
	branch := s.Config.Server.Update.Branch
	deferDays := s.Config.Server.Update.DeferDays
	autoInstall := s.Config.Server.Update.AutoInstall
	updateNotificationsEnabled := s.Config.Server.Notifications.UpdateAvailable
	s.configMu.RUnlock()
	if branch == "" {
		branch = "stable"
	}
	checker := newScheduledUpdateChecker(&update.Config{
		Enabled: true, RepoOwner: "casapps", RepoName: "casspeed", Branch: branch, CurrentVer: s.version,
		BuildEpoch: parseBuildEpoch(s.Config.Runtime.BuildEpoch),
	})
	checkedAt := time.Now().UTC()
	release, err := checker.CheckForUpdatesForChannelContext(ctx, branch, deferDays, true, checkedAt)
	if err != nil {
		return fmt.Errorf("check update channel %s: %w", branch, err)
	}
	latestVersion := s.version
	available := false
	if release != nil && release.Eligible && !release.Deferred && release.Version != "" {
		latestVersion = release.Version
		available = true
	}
	previous, previousErr := s.SchedulerStore.GetUpdateCheckState(ctx)
	if err := s.SchedulerStore.SaveUpdateCheckState(ctx, store.UpdateCheckState{
		ID: "server", Channel: branch, CurrentVersion: s.version, LatestVersion: latestVersion,
		Available: available, CheckedAt: checkedAt,
	}); err != nil {
		return err
	}
	shouldNotify := false
	sharedClusterState := false
	if shared, ok := s.Store.(store.SharedClusterNodeStore); ok && shared.IsSharedClusterStore() {
		stateStore, ok := s.Store.(store.ClusterStateStore)
		if !ok {
			return fmt.Errorf("shared database does not provide cluster state storage")
		}
		sharedClusterState = true
		notifiedVersion, err := stateStore.GetClusterState(ctx, "update.notified_version")
		if err != nil {
			return fmt.Errorf("read update notification state: %w", err)
		}
		shouldNotify = updateNotificationsEnabled && available && notifiedVersion != latestVersion
	} else {
		previousNotifiedVersion := ""
		if previousErr == nil && previous != nil {
			previousNotifiedVersion = previous.NotifiedVersion
		}
		shouldNotify = updateNotificationsEnabled && available && previousNotifiedVersion != latestVersion
	}
	link := "/server/" + configuredAdminPath(s.Config) + "/updates"
	if shouldNotify {
		message := fmt.Sprintf("Version %s is available for the %s channel. Run casspeed --update yes to apply it.", latestVersion, branch)
		if autoInstall && (!scheduledUpdateStartedElevated() || runtime.GOOS == "windows") {
			manual := "Run casspeed --update yes to apply it."
			if runtime.GOOS != "windows" {
				manual = "Run sudo casspeed --update yes to apply the system update."
			}
			message = fmt.Sprintf("Version %s is available. %s", latestVersion, manual)
		}
		if err := notifyScheduledUpdateAvailable(s, ctx, message, link); err != nil {
			return fmt.Errorf("notify administrators about update %s: %w", latestVersion, err)
		}
		if sharedClusterState {
			stateStore := s.Store.(store.ClusterStateStore)
			if err := stateStore.SetClusterState(ctx, "update.notified_version", latestVersion, nil); err != nil {
				return fmt.Errorf("persist update notification state: %w", err)
			}
		} else if err := s.SchedulerStore.SetUpdateNotifiedVersion(ctx, latestVersion); err != nil {
			return err
		}
	}
	if available && autoInstall {
		if shared, ok := s.Store.(store.SharedClusterNodeStore); ok && shared.IsSharedClusterStore() {
			return s.startClusterUpdateRollout(ctx, latestVersion, branch)
		}
		if !scheduledUpdateStartedElevated() || runtime.GOOS == "windows" {
			if s.Logger != nil {
				s.Logger.AuditLog("update.install_skipped", map[string]interface{}{"reason": "not_elevated", "version": latestVersion})
			}
			return nil
		}
		if update.VersionPreviouslyFailed(s.DataDir, latestVersion) {
			return nil
		}
		stager, ok := checker.(scheduledUpdateStager)
		if !ok {
			return fmt.Errorf("update checker does not support safe staging")
		}
		if err := stager.StageUpdate(ctx, release, s.DataDir); err != nil {
			if s.Logger != nil {
				s.Logger.AuditLog("update.failed", map[string]interface{}{"attempted_version": latestVersion, "failure_stage": "staging"})
			}
			notifyErr := s.NotifyAdminEvent(ctx, "update_failed", "error", "Update failed", fmt.Sprintf("Update to version %s failed during staging. The current version remains running.", latestVersion), link)
			return errors.Join(fmt.Errorf("stage update %s: %w", latestVersion, err), update.MarkVersionFailed(s.DataDir, latestVersion), notifyErr)
		}
		if s.Logger != nil {
			s.Logger.AuditLog("update.staged", map[string]interface{}{"version": latestVersion})
		}
		manager := serviceManager.New("casspeed", "", "casspeed")
		initSystem := manager.InitSystem()
		if initSystem == "openrc" || initSystem == "sysv" {
			return s.NotifyAdminEvent(ctx, "update_staged", "info", "Update staged", fmt.Sprintf("Version %s is staged. Restart the service to apply it.", latestVersion), link)
		}
		s.RequestUpdateRestart()
	}
	return nil
}

func parseBuildEpoch(value string) int64 {
	epoch, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if err != nil || epoch <= 0 {
		return 0
	}
	return epoch
}

func (s *Server) refreshPublicIPTask(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	refreshPublicIPAddresses()
	return nil
}

func (s *Server) rotateLogs(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.Logger == nil {
		return nil
	}
	return s.Logger.RotateLogs(time.Now().UTC())
}

func (s *Server) retryKeyserverPublication(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.SecurityKeypair == nil {
		return nil
	}
	hosts := s.configuredKeyservers()
	if len(hosts) == 0 {
		return nil
	}
	return s.SecurityKeypair.PublishKey(ctx, hosts, time.Now().UTC())
}

func (s *Server) runScheduledHealthCheck(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.listenerMu.Lock()
	state := s.listenerState
	s.listenerMu.Unlock()
	if state == nil {
		return errors.New("server listener is unavailable")
	}
	state.mu.RLock()
	active := state.active
	state.mu.RUnlock()
	if active == nil || len(active.listeners) == 0 {
		return errors.New("server listener is unavailable")
	}
	listener := active.listeners[0]
	useTLS := false
	for i, server := range active.servers {
		if server.TLSConfig != nil {
			listener = active.listeners[i]
			useTLS = true
			break
		}
	}
	host, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		return fmt.Errorf("resolve bound health listener: %w", err)
	}
	if ip := net.ParseIP(host); ip == nil || ip.IsUnspecified() {
		if ip != nil && ip.To4() == nil {
			host = "::1"
		} else {
			host = "127.0.0.1"
		}
	} else if ip.To4() != nil {
		host = "127.0.0.1"
	} else {
		host = "::1"
	}
	scheme := "http"
	transport := &http.Transport{Proxy: nil}
	if useTLS {
		scheme = "https"
		// The local listener's certificate is not part of this health check.
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
	defer transport.CloseIdleConnections()
	version := "v1"
	if s.Config != nil && s.Config.Server.APIVersion != "" {
		version = s.Config.Server.APIVersion
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+net.JoinHostPort(host, port)+"/api/"+version+"/server/healthz", nil)
	if err != nil {
		return fmt.Errorf("create self-health request: %w", err)
	}
	response, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("self-health request failed: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK && response.StatusCode != http.StatusServiceUnavailable {
		return fmt.Errorf("self-health request returned HTTP %d", response.StatusCode)
	}
	return nil
}

func (s *Server) runScheduledHealthProbeRefresh(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.refreshHealthSnapshot()
	return nil
}

func (s *Server) runScheduledDatabaseCheck(ctx context.Context) error {
	if s.Store == nil {
		return errors.New("database store is unavailable")
	}
	probeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	databaseOK := databaseReady(probeCtx, s.Store)
	cancel()
	state := operationalStateFor(s)
	now := time.Now().UTC()
	state.mu.Lock()
	if databaseOK {
		recovered := state.databaseFailures > 0
		state.databaseFailures = 0
		state.databaseFirstFailed = time.Time{}
		state.databaseNotifiedAt = time.Time{}
		state.mu.Unlock()
		if recovered && s.Logger != nil && s.Logger.Server != nil {
			s.Logger.Server.Printf("INFO: Database connection recovered")
		}
		return nil
	}
	if state.databaseFailures == 0 {
		state.databaseFirstFailed = now
	}
	state.databaseFailures++
	failures := state.databaseFailures
	firstFailed := state.databaseFirstFailed
	lastNotified := state.databaseNotifiedAt
	state.mu.Unlock()

	remote := s.Config != nil && s.Config.Server.Database.Driver != "" && config.NormalizeDatabaseDriver(s.Config.Server.Database.Driver) != "sqlite"
	if !remote && failures < 3 {
		return errors.New("database connectivity probe failed")
	}
	if !lastNotified.IsZero() && now.Sub(lastNotified) < 24*time.Hour {
		return errors.New("database connectivity probe failed")
	}
	message := fmt.Sprintf("Database connectivity probe failed. The failure began at %s.", firstFailed.Format(time.RFC3339))
	if err := s.NotifyAdminEvent(ctx, "database_error", "error", "Database connection problem", message, "/server/"+configuredAdminPath(s.Config)+"/database"); err != nil {
		return fmt.Errorf("notify administrators about database connectivity failure: %w", err)
	}
	if s.Logger != nil && s.Logger.Server != nil {
		s.Logger.Server.Printf("ERROR: database connectivity probe failed since %s", firstFailed.Format(time.RFC3339))
	}
	state.mu.Lock()
	state.databaseNotifiedAt = now
	state.mu.Unlock()
	return errors.New("database connectivity probe failed")
}

func (s *Server) runScheduledDiskCheck(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	backupDirectory := s.adminBackupDirectory()
	paths := []string{s.DataDir, s.LogDir, backupDirectory}
	seen := make(map[string]struct{}, len(paths))
	state := operationalStateFor(s)
	threshold := 85
	for _, path := range paths {
		if strings.TrimSpace(path) == "" {
			continue
		}
		if err := os.MkdirAll(path, 0700); err != nil {
			if path == backupDirectory {
				if s.Logger != nil && s.Logger.Server != nil {
					s.Logger.Server.Printf("WARN: configured backup directory is unavailable during disk check")
				}
				continue
			}
			return fmt.Errorf("create application directory for disk check: %w", err)
		}
		volume, err := diskVolumeKey(path)
		if err != nil {
			return fmt.Errorf("identify filesystem for disk check: %w", err)
		}
		if _, exists := seen[volume]; exists {
			continue
		}
		seen[volume] = struct{}{}
		used, err := diskUsagePercent(path)
		if err != nil {
			return fmt.Errorf("measure disk usage for %s: %w", path, err)
		}
		free, err := diskFreeBytes(path)
		if err != nil {
			return fmt.Errorf("measure free disk space for %s: %w", path, err)
		}
		state.mu.Lock()
		wasActive := state.diskActive[volume]
		if used <= threshold-5 {
			if wasActive && s.Logger != nil && s.Logger.Server != nil {
				s.Logger.Server.Printf("INFO: Disk space recovered on %s", path)
			}
			delete(state.diskActive, volume)
			delete(state.diskNotifiedAt, volume)
			state.mu.Unlock()
			continue
		}
		if used < threshold {
			state.mu.Unlock()
			continue
		}
		state.diskActive[volume] = true
		lastNotified := state.diskNotifiedAt[volume]
		state.mu.Unlock()
		if s.Config != nil && !s.Config.Server.Notifications.SecurityAlerts {
			continue
		}
		if !lastNotified.IsZero() && time.Since(lastNotified) < 24*time.Hour {
			continue
		}
		if s.Logger != nil && s.Logger.Server != nil {
			s.Logger.Server.Printf("WARN: disk_low path=%q used_percent=%d free_bytes=%d threshold_percent=%d", path, used, free, threshold)
		}
		message := fmt.Sprintf("Disk usage for %s is %d%%; %d bytes remain (threshold %d%%).", path, used, free, threshold)
		if err := s.NotifyAdminEvent(ctx, "disk_low", "warning", "Disk space low", message, "/server/"+configuredAdminPath(s.Config)+"/logs"); err != nil {
			return fmt.Errorf("notify administrators about low disk space: %w", err)
		}
		state.mu.Lock()
		state.diskNotifiedAt[volume] = time.Now().UTC()
		state.mu.Unlock()
	}
	return nil
}

func diskVolumeKey(path string) (string, error) {
	info, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	system := reflect.ValueOf(info.Sys())
	if system.Kind() == reflect.Pointer {
		system = system.Elem()
	}
	if system.IsValid() && system.Kind() == reflect.Struct {
		device := system.FieldByName("Dev")
		if device.IsValid() {
			return fmt.Sprintf("device:%v", device.Interface()), nil
		}
	}
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if volume := filepath.VolumeName(absolute); volume != "" {
		return strings.ToLower(volume), nil
	}
	return filepath.Clean(absolute), nil
}

func (s *Server) runScheduledTorHealthCheck(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	state := s.currentTorState()
	if state.Status == "disabled" || state.Status == "starting" || state.Running {
		return nil
	}
	s.overlayMu.RLock()
	manager := s.torManager
	s.overlayMu.RUnlock()
	if manager == nil {
		return fmt.Errorf("tor manager is unavailable while Tor health is %s", state.Status)
	}
	if err := manager.Restart(); err != nil {
		return fmt.Errorf("restart unhealthy Tor service: %w", err)
	}
	return nil
}

func (s *Server) runScheduledI2PHealthCheck(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	state := s.currentI2PState()
	if state.Status == "disabled" || state.Status == "starting" || state.Status == "building" || state.Running {
		return nil
	}
	s.overlayMu.RLock()
	manager := s.i2pManager
	s.overlayMu.RUnlock()
	if manager == nil {
		return fmt.Errorf("i2p manager is unavailable while I2P health is %s", state.Status)
	}
	s.configMu.RLock()
	configured := s.Config.Server.I2P
	s.configMu.RUnlock()
	if err := manager.UpdateConfig(s.i2pRuntimeConfig(filepath.Dir(s.ConfigPath), s.DataDir, s.LogDir, configured)); err != nil {
		return fmt.Errorf("restart unhealthy I2P service: %w", err)
	}
	return nil
}

func (s *Server) cleanupExpiredIPBlocks(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := s.removeExpiredIPBlocks(time.Now().UTC()); err != nil {
		return fmt.Errorf("remove expired IP blocks: %w", err)
	}
	return nil
}

func (s *Server) updateMissingGeoIPDatabases() {
	if strings.HasSuffix(os.Args[0], ".test") || s.Scheduler == nil {
		return
	}
	directory := filepath.Join(s.DataDir, "security", "geoip")
	for _, id := range securitydata.GeoIPDatabaseIDs() {
		if securitydata.GeoIPDatabaseHealth(directory, id, time.Now().UTC()) != "ok" {
			if err := s.Scheduler.RunTaskNow("geoip_update"); err != nil && s.Logger != nil && s.Logger.Error != nil {
				s.Logger.Error.Printf("could not start initial GeoIP database update: %v", err)
			}
			return
		}
	}
}

func (s *Server) updateMissingSecurityDatabases() {
	if strings.HasSuffix(os.Args[0], ".test") || s.Scheduler == nil || s.Config == nil {
		return
	}
	cveDirectory := filepath.Join(s.DataDir, "security", "cve")
	needsUpdate := securityDatasetHealth(filepath.Join(cveDirectory, "nvd.json"), filepath.Join(cveDirectory, ".last_updated")) != "ok"
	if s.Config.Data.Trivy.Enabled {
		trivyDirectory := filepath.Join(cveDirectory, "trivy")
		if securitydata.ValidateTrivyDatabase(trivyDirectory) != nil || securityDatasetHealth(filepath.Join(trivyDirectory, "trivy.db"), filepath.Join(trivyDirectory, ".last_updated")) != "ok" {
			needsUpdate = true
		}
	}
	if !needsUpdate {
		return
	}
	if err := s.Scheduler.RunTaskNow("cve_update"); err != nil && s.Logger != nil && s.Logger.Error != nil {
		s.Logger.Error.Printf("could not start initial security database update: %v", err)
	}
}

func (s *Server) configuredSchedulerTask(id, name, fallback string, handler func(context.Context) error) *scheduler.Task {
	configuration, configured := s.Config.Server.Scheduler.Tasks[id]
	task := &scheduler.Task{
		ID: id, Name: name, TaskType: schedulerTaskType(id), Schedule: fallback, Enabled: true, Handler: handler,
		RetryDelay: 5 * time.Minute, MaxRetries: 3, Timeout: time.Hour,
	}
	if task.TaskType == "global" {
		task.ShouldRun = s.shouldRunClusterWideSchedulerTask
	}
	if !configured {
		return task
	}
	if configuration.Schedule != "" {
		task.Schedule = configuration.Schedule
	}
	if schedulerTaskCanDisable(id) {
		task.Enabled = configuration.Enabled
	} else {
		task.Enabled = true
	}
	task.RetryOnFail = configuration.RetryOnFail
	if configuration.RetryDelay != "" {
		if delay, err := time.ParseDuration(configuration.RetryDelay); err == nil && delay >= 0 {
			task.RetryDelay = delay
		} else if s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("invalid retry delay for scheduled task %s: %q; using 5m", id, configuration.RetryDelay)
		}
	}
	if configuration.Timeout != "" {
		if timeout, err := time.ParseDuration(configuration.Timeout); err == nil && timeout > 0 {
			task.Timeout = timeout
		} else if s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("invalid timeout for scheduled task %s: %q; using 1h", id, configuration.Timeout)
		}
	}
	if id == "cve_update" {
		task.MaxRetries = 4
		task.ShouldRetry = securitydata.IsRetryable
	}
	return task
}

func (s *Server) shouldRunClusterWideSchedulerTask(ctx context.Context) (bool, string, error) {
	shared, ok := s.Store.(store.SharedClusterNodeStore)
	if !ok || !shared.IsSharedClusterStore() {
		return true, "", nil
	}
	state, ok := s.Store.(store.ClusterStateStore)
	if !ok {
		return false, "", errors.New("cluster state storage is unavailable")
	}
	primaryID, err := s.currentClusterPrimaryID(ctx, state, shared)
	if err != nil {
		return false, "", err
	}
	if primaryID == "" {
		return false, "no healthy cluster primary is available", nil
	}
	if primaryID != s.localClusterNodeID() {
		return false, "cluster-wide scheduled tasks run only on the elected primary", nil
	}
	return true, "", nil
}

func schedulerTaskType(id string) string {
	switch id {
	case "backup_daily", "backup_hourly", "session_cleanup", "public_ip_refresh", "token_cleanup", "log_rotation", "healthcheck_self", "health_probe", "tor_health", "i2p_health", "cluster_heartbeat", "cluster_secret_sync", "cluster_update_rollout", "geoip_update", "blocklist_update", "cve_update", "database_check", "disk_check":
		return "local"
	default:
		return "global"
	}
}

func schedulerTaskCanDisable(id string) bool {
	switch id {
	case "geoip_update", "blocklist_update", "cve_update", "update_check", "public_ip_refresh", "disk_check", "backup_daily", "backup_hourly":
		return true
	default:
		return false
	}
}

func (s *Server) updateScheduledCVEDatabases(ctx context.Context) error {
	if s.Config == nil {
		return fmt.Errorf("security database configuration is unavailable")
	}
	updater := &securitydata.NVDUpdater{
		Directory: filepath.Join(s.DataDir, "security", "cve"),
		Source:    s.Config.Data.CVE.Source,
	}
	if s.Logger != nil && s.Logger.Server != nil {
		updater.Warnf = s.Logger.Server.Printf
	}
	if err := updater.Update(ctx); err != nil {
		if s.Logger != nil && s.Logger.Server != nil {
			s.Logger.Server.Printf("WARN: NVD security database update failed: %v", err)
		}
		return err
	}
	if s.Config.Data.Trivy.Enabled {
		trivy := &securitydata.TrivyUpdater{
			Directory: filepath.Join(s.DataDir, "security", "cve", "trivy"),
			Source:    s.Config.Data.Trivy.Source,
		}
		if err := trivy.Update(ctx); err != nil {
			if s.Logger != nil && s.Logger.Server != nil {
				s.Logger.Server.Printf("WARN: Trivy security database update failed: %v", err)
			}
			return err
		}
	}
	return nil
}

func (s *Server) updateScheduledGeoIP(ctx context.Context) error {
	updateErr := securitydata.UpdateGeoIP(ctx, filepath.Join(s.DataDir, "security", "geoip"), nil)
	if cacheErr := s.refreshGeoIPMetadataCache(ctx); cacheErr != nil && s.Logger != nil && s.Logger.Server != nil {
		s.Logger.Server.Printf("WARN: unable to refresh GeoIP metadata cache: %v", cacheErr)
	}
	if err := updateErr; err != nil {
		if s.Logger != nil && s.Logger.Server != nil {
			s.Logger.Server.Printf("WARN: GeoIP database update failed: %v", err)
		}
		if s.geoIPDatabasesDegraded() {
			link := "/server/" + configuredAdminPath(s.Config) + "/network/geoip"
			if notifyErr := s.NotifyAdminEvent(ctx, "geoip_outdated", "warning", "GeoIP databases need attention", "One or more GeoIP databases are missing, invalid, or out of date. Review the network settings.", link); notifyErr != nil && s.Logger != nil && s.Logger.Server != nil {
				s.Logger.Server.Printf("WARN: GeoIP status notification failed: %v", notifyErr)
			}
		}
		return err
	}
	return nil
}

func (s *Server) geoIPDatabasesDegraded() bool {
	if s == nil || s.DataDir == "" {
		return true
	}
	directory := filepath.Join(s.DataDir, "security", "geoip")
	now := time.Now().UTC()
	for _, id := range securitydata.GeoIPDatabaseIDs() {
		if securitydata.GeoIPDatabaseHealth(directory, id, now) != "ok" {
			return true
		}
	}
	return false
}

func (s *Server) cleanupSessions(ctx context.Context) error {
	if err := s.Store.DeleteExpiredSessions(ctx); err != nil {
		return fmt.Errorf("remove expired user sessions: %w", err)
	}
	if err := s.Store.DeleteExpiredAdminSessions(ctx); err != nil {
		return fmt.Errorf("remove expired admin sessions: %w", err)
	}
	if s.Config != nil && s.Config.Test.ResultsRetention > 0 {
		cutoff := time.Now().UTC().AddDate(0, 0, -s.Config.Test.ResultsRetention)
		if err := s.Store.DeleteAnonymousSpeedTestsBefore(ctx, cutoff); err != nil {
			return fmt.Errorf("remove expired anonymous speed tests: %w", err)
		}
	}
	return nil
}

func (s *Server) cleanupTokens(ctx context.Context) error {
	if cleaner, ok := s.Store.(store.ExpiredInviteCleanupStore); ok {
		if err := cleaner.ExpireInvites(ctx, time.Now().UTC()); err != nil {
			return fmt.Errorf("mark expired user and administrator invites: %w", err)
		}
	}
	if err := s.Store.DeleteExpiredAPITokens(ctx, time.Now().UTC()); err != nil {
		return fmt.Errorf("remove expired API tokens: %w", err)
	}
	if err := s.Store.DeleteExpiredPasswordResetTokens(ctx, time.Now().UTC()); err != nil {
		return fmt.Errorf("remove expired password reset tokens: %w", err)
	}
	if err := s.Store.DeleteExpiredCaptchaChallenges(ctx, time.Now().UTC()); err != nil {
		return fmt.Errorf("remove expired CAPTCHA challenges: %w", err)
	}
	if cleaner, ok := s.Store.(store.ExpiredMFACleanupStore); ok {
		if err := cleaner.CleanupExpiredMFA(ctx, time.Now().UTC()); err != nil {
			return fmt.Errorf("remove expired MFA setup and proof records: %w", err)
		}
	}
	return nil
}

func (s *Server) cleanupSecurityData(ctx context.Context) error {
	if err := s.cleanupEncryptionKeyRotation(ctx, time.Now().UTC()); err != nil {
		return fmt.Errorf("remove expired previous encryption key: %w", err)
	}
	if _, err := s.SecurityReports.Cleanup(ctx, time.Now().UTC()); err != nil {
		return fmt.Errorf("remove expired security reports: %w", err)
	}
	if err := s.cleanupIPBlockHistory(time.Now().UTC()); err != nil {
		return fmt.Errorf("remove expired IP block history: %w", err)
	}
	if err := s.SecurityKeypair.CleanupOldPrivateKey(time.Now().UTC()); err != nil {
		return fmt.Errorf("remove retired security key: %w", err)
	}
	if cleanup, ok := s.Store.(interface {
		CleanupExpiredComplianceReports(context.Context, time.Time) (int64, error)
	}); ok {
		if _, err := cleanup.CleanupExpiredComplianceReports(ctx, time.Now().UTC()); err != nil {
			return fmt.Errorf("remove expired compliance reports: %w", err)
		}
	}
	if cleanup, ok := s.Store.(interface {
		CleanupPremigrationSnapshots(context.Context, time.Time) error
	}); ok {
		if err := cleanup.CleanupPremigrationSnapshots(ctx, time.Now().UTC()); err != nil {
			return fmt.Errorf("remove expired database pre-migration snapshots: %w", err)
		}
	}
	return nil
}

func (s *Server) cleanupIPBlockHistory(now time.Time) error {
	if s.Config == nil {
		return fmt.Errorf("IP block history retention configuration is unavailable")
	}
	s.configMu.RLock()
	retentionDays := s.Config.Server.Security.IPBlock.HistoryRetentionDays
	s.configMu.RUnlock()
	if retentionDays < 1 || retentionDays > 3650 {
		return fmt.Errorf("IP block history retention must be between 1 and 3650 days")
	}
	adminNetworkStateMu.Lock()
	defer adminNetworkStateMu.Unlock()
	state, err := s.loadAdminNetworkSecurityState()
	if err != nil {
		return err
	}
	cutoff := now.UTC().AddDate(0, 0, -retentionDays)
	kept := state.Blocks[:0]
	removed := false
	for _, block := range state.Blocks {
		if block.Type == "permanent" {
			kept = append(kept, block)
			continue
		}
		var historyAt time.Time
		if block.ReleasedAt != nil {
			historyAt = *block.ReleasedAt
		} else if block.ExpiresAt != nil && !block.ExpiresAt.After(now) {
			historyAt = *block.ExpiresAt
		}
		if !historyAt.IsZero() && historyAt.Before(cutoff) {
			removed = true
			continue
		}
		kept = append(kept, block)
	}
	if !removed {
		return nil
	}
	state.Blocks = kept
	return s.saveAdminNetworkSecurityState(state)
}
