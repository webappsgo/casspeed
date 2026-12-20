package store

import (
	"errors"
	"strings"
)

var ErrClusterJoinTokenPending = errors.New("a join token is already pending for hostname")

func clusterJoinHostnameConflict(err error) bool {
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "idx_cluster_join_tokens_hostname_active") || strings.Contains(message, "cluster_join_tokens.hostname")
}
