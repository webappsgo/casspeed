package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/server/store"
	serviceManager "github.com/casapps/casspeed/src/svcmgr"
	"github.com/casapps/casspeed/src/update"
)

const clusterUpdateRolloutStateKey = "update.rollout"

var errClusterUpdateRolloutChanged = errors.New("cluster update rollout changed concurrently")

type clusterUpdateRollout struct {
	Version       string    `json:"version"`
	Channel       string    `json:"channel"`
	Status        string    `json:"status"`
	TargetNodeID  string    `json:"target_node_id,omitempty"`
	TargetSince   time.Time `json:"target_since,omitempty"`
	Completed     []string  `json:"completed,omitempty"`
	FailureReason string    `json:"failure_reason,omitempty"`
	WaitingReason string    `json:"waiting_reason,omitempty"`
	UpdatedAt     time.Time `json:"updated_at"`
}

func (s *Server) startClusterUpdateRollout(ctx context.Context, version, channel string) error {
	shared, ok := s.Store.(store.SharedClusterNodeStore)
	if !ok || !shared.IsSharedClusterStore() {
		return errors.New("cluster update rollout requires shared cluster storage")
	}
	stateStore, ok := s.Store.(store.ClusterStateStore)
	if !ok {
		return errors.New("shared cluster update state is unavailable")
	}
	if !validStagedClusterUpdateVersion(version) || (channel != "stable" && channel != "beta" && channel != "devel") {
		return errors.New("cluster update rollout has invalid release metadata")
	}
	for attempt := 0; attempt < 5; attempt++ {
		current, err := stateStore.GetClusterState(ctx, clusterUpdateRolloutStateKey)
		if err != nil {
			return fmt.Errorf("read cluster update rollout: %w", err)
		}
		if current != "" {
			var existing clusterUpdateRollout
			if err := json.Unmarshal([]byte(current), &existing); err != nil {
				return fmt.Errorf("decode cluster update rollout: %w", err)
			}
			if existing.Version == version {
				return nil
			}
			if existing.Status != "complete" && existing.Status != "failed" {
				return fmt.Errorf("cluster update rollout for %s is still %s", existing.Version, existing.Status)
			}
		}
		next := clusterUpdateRollout{Version: version, Channel: channel, Status: "pending", UpdatedAt: time.Now().UTC()}
		encoded, err := json.Marshal(next)
		if err != nil {
			return fmt.Errorf("encode cluster update rollout: %w", err)
		}
		if won, err := stateStore.CompareAndSwapClusterState(ctx, clusterUpdateRolloutStateKey, current, string(encoded), nil); err != nil {
			return fmt.Errorf("start cluster update rollout: %w", err)
		} else if won {
			return nil
		}
	}
	return errors.New("cluster update rollout changed concurrently; retry on the next scheduler tick")
}

func (s *Server) getClusterUpdateRollout(ctx context.Context) (*clusterUpdateRollout, error) {
	shared, ok := s.Store.(store.SharedClusterNodeStore)
	if !ok || !shared.IsSharedClusterStore() {
		return nil, nil
	}
	stateStore, ok := s.Store.(store.ClusterStateStore)
	if !ok {
		return nil, nil
	}
	encoded, err := stateStore.GetClusterState(ctx, clusterUpdateRolloutStateKey)
	if err != nil || encoded == "" {
		return nil, err
	}
	var rollout clusterUpdateRollout
	if err := json.Unmarshal([]byte(encoded), &rollout); err != nil {
		return nil, fmt.Errorf("decode cluster update rollout: %w", err)
	}
	if !validStagedClusterUpdateVersion(rollout.Version) || rollout.Status == "" {
		return nil, errors.New("cluster update rollout state is invalid")
	}
	return &rollout, nil
}

func (s *Server) processClusterUpdateRollout(ctx context.Context) (resultErr error) {
	defer func() {
		if errors.Is(resultErr, errClusterUpdateRolloutChanged) {
			resultErr = nil
		}
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	shared, ok := s.Store.(store.SharedClusterNodeStore)
	if !ok || !shared.IsSharedClusterStore() {
		return nil
	}
	stateStore, ok := s.Store.(store.ClusterStateStore)
	if !ok {
		return errors.New("shared cluster update state is unavailable")
	}
	rollout, err := s.getClusterUpdateRollout(ctx)
	if err != nil || rollout == nil || rollout.Status == "complete" || rollout.Status == "failed" {
		return err
	}
	nodes, err := shared.ListClusterNodes(ctx, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("list nodes for update rollout: %w", err)
	}
	if len(nodes) == 0 {
		return errors.New("cluster update rollout has no registered nodes")
	}
	nodeID := s.localClusterNodeID()
	if rollout.TargetNodeID == "" {
		if err := s.assignNextClusterUpdateNode(ctx, stateStore, rollout, nodes); err != nil {
			return err
		}
		rollout, err = s.getClusterUpdateRollout(ctx)
		if err != nil || rollout == nil {
			return err
		}
		if rollout.TargetNodeID == "" {
			return nil
		}
	}
	target := clusterNodeByID(nodes, rollout.TargetNodeID)
	if target == nil {
		return s.failClusterUpdateRollout(ctx, stateStore, rollout, "target node is no longer registered")
	}
	if nodeID == rollout.TargetNodeID && update.VersionPreviouslyFailed(s.DataDir, rollout.Version) {
		return s.failClusterUpdateRollout(ctx, stateStore, rollout, "the target node rolled back this release")
	}
	if target.Status == "healthy" && target.Version == rollout.Version {
		if err := s.advanceClusterUpdateRollout(ctx, stateStore, rollout, nodes); err != nil {
			return err
		}
		return nil
	}
	if target.Status == "offline" || target.Status == "degraded" {
		if !rollout.TargetSince.IsZero() && time.Since(rollout.TargetSince) >= 10*time.Minute {
			return s.failClusterUpdateRollout(ctx, stateStore, rollout, "target node did not become healthy at the requested version")
		}
		return nil
	}
	if rollout.Status == "staged" || rollout.Status == "restarting" || rollout.Status == "manual" {
		return nil
	}
	if nodeID != rollout.TargetNodeID {
		return nil
	}
	return s.stageClusterUpdateOnTarget(ctx, stateStore, rollout)
}

func (s *Server) assignNextClusterUpdateNode(ctx context.Context, stateStore store.ClusterStateStore, rollout *clusterUpdateRollout, nodes []store.ClusterNode) error {
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
	completed := clusterUpdateCompletedSet(rollout.Completed)
	for _, node := range nodes {
		if completed[node.ID] || node.Version == rollout.Version {
			continue
		}
		if node.Status != "healthy" {
			continue
		}
		return s.updateClusterRollout(ctx, stateStore, rollout, func(next *clusterUpdateRollout) {
			next.TargetNodeID = node.ID
			next.TargetSince = time.Now().UTC()
			next.Status = "installing"
			next.WaitingReason = ""
		})
	}
	for _, node := range nodes {
		if node.Version == rollout.Version && node.Status == "healthy" {
			continue
		}
		return s.updateClusterRollout(ctx, stateStore, rollout, func(next *clusterUpdateRollout) {
			next.TargetNodeID = ""
			next.TargetSince = time.Time{}
			next.Status = "pending"
			next.WaitingReason = "waiting for a healthy node before assigning the next update target"
			next.UpdatedAt = time.Now().UTC()
		})
	}
	return s.updateClusterRollout(ctx, stateStore, rollout, func(next *clusterUpdateRollout) {
		next.TargetNodeID = ""
		next.Status = "complete"
		next.WaitingReason = ""
		next.UpdatedAt = time.Now().UTC()
	})
}

func (s *Server) advanceClusterUpdateRollout(ctx context.Context, stateStore store.ClusterStateStore, rollout *clusterUpdateRollout, nodes []store.ClusterNode) error {
	completed := append(append([]string(nil), rollout.Completed...), rollout.TargetNodeID)
	next := *rollout
	next.Completed = uniqueClusterNodeIDs(completed)
	next.TargetNodeID = ""
	next.TargetSince = time.Time{}
	next.Status = "pending"
	next.UpdatedAt = time.Now().UTC()
	if err := s.replaceClusterUpdateRollout(ctx, stateStore, rollout, &next); err != nil {
		return err
	}
	return s.assignNextClusterUpdateNode(ctx, stateStore, &next, nodes)
}

func (s *Server) stageClusterUpdateOnTarget(ctx context.Context, stateStore store.ClusterStateStore, rollout *clusterUpdateRollout) error {
	if update.VersionPreviouslyFailed(s.DataDir, rollout.Version) {
		return s.failClusterUpdateRollout(ctx, stateStore, rollout, "this release previously failed on the target node")
	}
	if !scheduledUpdateStartedElevated() || runtime.GOOS == "windows" {
		link := "/server/" + configuredAdminPath(s.Config) + "/updates"
		manual := "Run casspeed --update yes to apply it."
		if runtime.GOOS != "windows" {
			manual = "Run sudo casspeed --update yes to apply the system update."
		}
		if err := s.NotifyAdminEvent(ctx, "update_available", "info", "Update available", fmt.Sprintf("Version %s is available. %s", rollout.Version, manual), link); err != nil {
			return err
		}
		if s.Logger != nil {
			s.Logger.AuditLog("update.install_skipped", map[string]interface{}{"reason": "not_elevated", "version": rollout.Version})
		}
		return s.updateClusterRollout(ctx, stateStore, rollout, func(next *clusterUpdateRollout) { next.Status = "manual" })
	}
	stagedVersion, err := update.StagedVersion(s.DataDir, "casspeed")
	if err != nil {
		return s.failClusterUpdateRollout(ctx, stateStore, rollout, "the target node has invalid staged update data")
	}
	if stagedVersion == rollout.Version {
		manager := serviceManager.New("casspeed", "", "casspeed")
		if initSystem := manager.InitSystem(); initSystem == "openrc" || initSystem == "sysv" {
			link := "/server/" + configuredAdminPath(s.Config) + "/updates"
			if err := s.NotifyAdminEvent(ctx, "update_staged", "info", "Update staged", fmt.Sprintf("Version %s is staged. Restart the service to apply it.", rollout.Version), link); err != nil {
				return err
			}
			return s.updateClusterRollout(ctx, stateStore, rollout, func(next *clusterUpdateRollout) { next.Status = "staged" })
		}
		if err := s.updateClusterRollout(ctx, stateStore, rollout, func(next *clusterUpdateRollout) { next.Status = "restarting" }); err != nil {
			return err
		}
		s.RequestUpdateRestart()
		return nil
	}
	if stagedVersion != "" {
		return s.failClusterUpdateRollout(ctx, stateStore, rollout, "a different update is already staged on the target node")
	}
	s.configMu.RLock()
	deferDays := s.Config.Server.Update.DeferDays
	s.configMu.RUnlock()
	checker := newScheduledUpdateChecker(&update.Config{Enabled: true, RepoOwner: "casapps", RepoName: "casspeed", Branch: rollout.Channel, CurrentVer: s.version, BuildEpoch: parseBuildEpoch(s.Config.Runtime.BuildEpoch)})
	release, err := checker.CheckForUpdatesForChannelContext(ctx, rollout.Channel, deferDays, true, time.Now().UTC())
	if err != nil {
		return fmt.Errorf("check rollout release on target node: %w", err)
	}
	if release == nil || !release.Eligible || release.Deferred || release.Version != rollout.Version {
		return s.failClusterUpdateRollout(ctx, stateStore, rollout, "the target node could not verify the selected release")
	}
	stager, ok := checker.(scheduledUpdateStager)
	if !ok {
		return s.failClusterUpdateRollout(ctx, stateStore, rollout, "the target node cannot safely stage updates")
	}
	if err := stager.StageUpdate(ctx, release, s.DataDir); err != nil {
		_ = update.MarkVersionFailed(s.DataDir, rollout.Version)
		return s.failClusterUpdateRollout(ctx, stateStore, rollout, "update staging failed on the target node")
	}
	if s.Logger != nil {
		s.Logger.AuditLog("update.staged", map[string]interface{}{"version": rollout.Version})
	}
	manager := serviceManager.New("casspeed", "", "casspeed")
	if initSystem := manager.InitSystem(); initSystem == "openrc" || initSystem == "sysv" {
		link := "/server/" + configuredAdminPath(s.Config) + "/updates"
		if err := s.NotifyAdminEvent(ctx, "update_staged", "info", "Update staged", fmt.Sprintf("Version %s is staged. Restart the service to apply it.", rollout.Version), link); err != nil {
			return err
		}
		return s.updateClusterRollout(ctx, stateStore, rollout, func(next *clusterUpdateRollout) { next.Status = "staged" })
	}
	if err := s.updateClusterRollout(ctx, stateStore, rollout, func(next *clusterUpdateRollout) { next.Status = "restarting" }); err != nil {
		return err
	}
	s.RequestUpdateRestart()
	return nil
}

func (s *Server) failClusterUpdateRollout(ctx context.Context, stateStore store.ClusterStateStore, rollout *clusterUpdateRollout, reason string) error {
	if err := s.updateClusterRollout(ctx, stateStore, rollout, func(next *clusterUpdateRollout) {
		next.Status = "failed"
		next.FailureReason = reason
	}); err != nil {
		return err
	}
	if s.Logger != nil {
		s.Logger.AuditLog("update.failed", map[string]interface{}{"attempted_version": rollout.Version, "failure_stage": "cluster_rollout"})
	}
	link := "/server/" + configuredAdminPath(s.Config) + "/updates"
	return s.NotifyAdminEvent(ctx, "update_failed", "error", "Update rollout stopped", fmt.Sprintf("Cluster rollout for version %s stopped: %s.", rollout.Version, reason), link)
}

func (s *Server) updateClusterRollout(ctx context.Context, stateStore store.ClusterStateStore, current *clusterUpdateRollout, mutate func(*clusterUpdateRollout)) error {
	next := *current
	mutate(&next)
	next.UpdatedAt = time.Now().UTC()
	return s.replaceClusterUpdateRollout(ctx, stateStore, current, &next)
}

func (s *Server) replaceClusterUpdateRollout(ctx context.Context, stateStore store.ClusterStateStore, current, next *clusterUpdateRollout) error {
	oldData, err := json.Marshal(current)
	if err != nil {
		return err
	}
	newData, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if won, err := stateStore.CompareAndSwapClusterState(ctx, clusterUpdateRolloutStateKey, string(oldData), string(newData), nil); err != nil {
		return fmt.Errorf("persist cluster update rollout: %w", err)
	} else if !won {
		return errClusterUpdateRolloutChanged
	}
	return nil
}

func clusterNodeByID(nodes []store.ClusterNode, id string) *store.ClusterNode {
	for index := range nodes {
		if nodes[index].ID == id {
			return &nodes[index]
		}
	}
	return nil
}

func clusterUpdateCompletedSet(nodes []string) map[string]bool {
	completed := make(map[string]bool, len(nodes))
	for _, id := range nodes {
		completed[id] = true
	}
	return completed
}

func uniqueClusterNodeIDs(nodes []string) []string {
	seen := make(map[string]bool, len(nodes))
	result := make([]string, 0, len(nodes))
	for _, node := range nodes {
		if node != "" && !seen[node] {
			seen[node] = true
			result = append(result, node)
		}
	}
	sort.Strings(result)
	return result
}

func validStagedClusterUpdateVersion(version string) bool {
	return strings.TrimSpace(version) != "" && !strings.ContainsAny(version, `/\\`) && version != "." && version != ".."
}
