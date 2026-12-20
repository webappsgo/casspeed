package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/casapps/casspeed/src/server/store"
)

type clusterAutomationIdentity struct {
	Data struct {
		InstanceID string  `json:"instance_id"`
		NodeID     string  `json:"node_id"`
		ClusterID  *string `json:"cluster_id"`
		Role       string  `json:"role"`
		PrimaryURL string  `json:"primary_url"`
		JoinURL    string  `json:"join_url"`
	} `json:"data"`
}

func (s *Server) startClusterAutomation(ctx context.Context) {
	s.seedClusterAPIKey(ctx)
	if strings.TrimSpace(os.Getenv("CLUSTER_API_SERVER")) == "" {
		return
	}
	if state, ok := s.Store.(store.ClusterStateStore); ok {
		if clusterID, _ := state.GetClusterState(ctx, "cluster.id"); clusterID != "" {
			return
		}
	}
	s.clusterJoinPending.Store(true)
	if strings.TrimSpace(os.Getenv("CLUSTER_API_KEY")) == "" {
		if s.Logger != nil && s.Logger.Error != nil {
			s.Logger.Error.Printf("CLUSTER_API_SERVER is set but CLUSTER_API_KEY is missing; automated cluster join is disabled")
		}
		return
	}
	go s.runClusterAutomation(ctx)
}

func (s *Server) runClusterAutomation(ctx context.Context) {
	key := strings.TrimSpace(os.Getenv("CLUSTER_API_KEY"))
	if !validClusterAPIKeyFormat(key) {
		return
	}
	rawURL := strings.TrimSpace(os.Getenv("CLUSTER_API_SERVER"))
	serverURL, urlErr := clusterAPIURLAllowed(rawURL)
	if urlErr == nil {
		if parsed, _ := url.Parse(serverURL); parsed.Scheme == "http" && s.Logger != nil && s.Logger.Server != nil {
			s.Logger.Server.Printf("WARN: CLUSTER_API_SERVER uses plain HTTP for a loopback, private, or single-label host; the cluster API key is sent without transport encryption")
		}
	}
	delay := 5 * time.Second
	var warned time.Time
	for {
		if ctx.Err() != nil {
			return
		}
		var err error
		if urlErr != nil {
			err = urlErr
		} else {
			err = s.automatedClusterJoinAttempt(ctx, serverURL, key)
		}
		if err == nil {
			s.clusterJoinPending.Store(false)
			if s.Logger != nil {
				s.Logger.AuditLog("cluster.automated_joined", map[string]interface{}{"actor": "cluster_api_key"})
			}
			s.RequestUpdateRestart()
			return
		}
		if time.Since(warned) >= 5*time.Minute {
			if s.Logger != nil && s.Logger.Error != nil {
				s.Logger.Error.Printf("automated cluster join to %s failed: %v", serverURL, err)
			}
			warned = time.Now()
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		delay *= 2
		if delay > 5*time.Minute {
			delay = 5 * time.Minute
		}
	}
}

func (s *Server) automatedClusterJoinAttempt(ctx context.Context, initialURL, key string) error {
	target := initialURL
	for hop := 0; hop < 4; hop++ {
		identity, err := s.fetchClusterAutomationIdentity(ctx, target, key)
		if err != nil {
			return err
		}
		if identity.Data.InstanceID == s.currentClusterInstanceID() {
			if err := s.initializeClusterAutomationPrimary(ctx, key); err != nil {
				return err
			}
			s.clusterJoinPending.Store(false)
			return nil
		}
		switch identity.Data.Role {
		case "primary":
			if identity.Data.JoinURL == "" {
				return fmt.Errorf("primary identity did not provide a join URL")
			}
			return s.joinClusterFromSourceURL(ctx, identity.Data.JoinURL, key)
		case "member":
			if hop == 3 {
				return fmt.Errorf("primary lookup exceeded three member hops")
			}
			var err error
			target, err = clusterAPIURLAllowed(identity.Data.PrimaryURL)
			if err != nil {
				return fmt.Errorf("member returned an invalid primary URL")
			}
		default:
			return fmt.Errorf("target reported role %q", identity.Data.Role)
		}
	}
	return fmt.Errorf("primary lookup failed")
}

func (s *Server) fetchClusterAutomationIdentity(ctx context.Context, target, key string) (clusterAutomationIdentity, error) {
	base, err := clusterAPIURLAllowed(target)
	if err != nil {
		return clusterAutomationIdentity{}, err
	}
	parsed, err := url.Parse(base)
	if err != nil {
		return clusterAutomationIdentity{}, err
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: clusterAPITransport(parsed.Scheme == "http"), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, base+s.Config.APIBasePath()+"/server/cluster/identity", nil)
	if err != nil {
		return clusterAutomationIdentity{}, err
	}
	request.Header.Set("Authorization", "Bearer "+key)
	response, err := client.Do(request)
	if err != nil {
		return clusterAutomationIdentity{}, err
	}
	if response.StatusCode != http.StatusOK {
		return clusterAutomationIdentity{}, errors.Join(fmt.Errorf("identity endpoint returned %s", response.Status), response.Body.Close())
	}
	var identity clusterAutomationIdentity
	decodeErr := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&identity)
	return identity, errors.Join(decodeErr, response.Body.Close())
}

func (s *Server) currentClusterInstanceID() string {
	s.instanceIDMu.Lock()
	defer s.instanceIDMu.Unlock()
	if s.instanceID == "" {
		s.instanceID = randomClusterInstanceID()
	}
	return s.instanceID
}

func (s *Server) initializeClusterAutomationPrimary(ctx context.Context, key string) error {
	state, ok := s.Store.(store.ClusterStateStore)
	if !ok {
		return fmt.Errorf("cluster state storage is unavailable")
	}
	if _, err := state.EnsureClusterID(ctx); err != nil {
		return err
	}
	nodes, ok := s.Store.(store.ClusterNodeStore)
	if !ok {
		return fmt.Errorf("cluster node storage is unavailable")
	}
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
	node, err := s.ensureLocalClusterNode(request, nodes, time.Now().UTC())
	if err != nil {
		return err
	}
	if err := state.SetClusterState(ctx, "cluster.primary_node_id", node.ID, nil); err != nil {
		return err
	}
	if err := state.SetClusterState(ctx, "cluster.api_key_hash", clusterAPIKeyHash(key), nil); err != nil {
		return err
	}
	if err := state.SetClusterState(ctx, "cluster.api_key_initialized", "1", nil); err != nil {
		return err
	}
	if s.Logger != nil {
		s.Logger.AuditLog("cluster.api_key_set", map[string]interface{}{"actor": "cluster_initialization"})
	}
	return nil
}

func (s *Server) joinClusterFromSourceURL(ctx context.Context, joinURL, key string) error {
	parsed, err := url.Parse(joinURL)
	if err != nil || parsed.Host == "" || parsed.Path == "" {
		return fmt.Errorf("primary returned an invalid join URL")
	}
	return s.joinClusterFromSourceAt(ctx, parsed.Scheme+"://"+parsed.Host, parsed.Path, key)
}
