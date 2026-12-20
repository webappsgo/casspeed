package swagger

import "testing"

func TestAgentOperationsAreComponentGatedAndScoped(t *testing.T) {
	want := map[string]string{
		"listAdminAgents":           "PART 33 Agent enabled",
		"createAdminAgent":          "PART 33 Agent enabled",
		"getAdminAgent":             "PART 33 Agent enabled",
		"updateAdminAgent":          "PART 33 Agent enabled",
		"removeAdminAgent":          "PART 33 Agent enabled",
		"regenerateAdminAgentToken": "PART 33 Agent enabled",
		"getAdminAgentMetrics":      "PART 33 Agent enabled",
		"registerAdminAgent":        "PART 33 Agent enabled",
		"heartbeatAdminAgent":       "PART 33 Agent enabled",
		"pollAdminAgentPolicy":      "PART 33 Agent enabled",
		"reportAdminAgentMetrics":   "PART 33 Agent enabled",
		"listUserAgents":            "PART 33 Agent enabled; PART 34 Multi-User enabled",
		"createUserAgent":           "PART 33 Agent enabled; PART 34 Multi-User enabled",
		"getUserAgent":              "PART 33 Agent enabled; PART 34 Multi-User enabled",
		"updateUserAgent":           "PART 33 Agent enabled; PART 34 Multi-User enabled",
		"removeUserAgent":           "PART 33 Agent enabled; PART 34 Multi-User enabled",
		"regenerateUserAgentToken":  "PART 33 Agent enabled; PART 34 Multi-User enabled",
		"getUserAgentMetrics":       "PART 33 Agent enabled; PART 34 Multi-User enabled",
		"registerUserAgent":         "PART 33 Agent enabled; PART 34 Multi-User enabled",
		"heartbeatUserAgent":        "PART 33 Agent enabled; PART 34 Multi-User enabled",
		"pollUserAgentPolicy":       "PART 33 Agent enabled; PART 34 Multi-User enabled",
		"reportUserAgentMetrics":    "PART 33 Agent enabled; PART 34 Multi-User enabled",
		"downloadUserAgentBinary":   "PART 33 Agent enabled; PART 34 Multi-User enabled",
		"downloadAdminAgentBinary":  "PART 33 Agent enabled",
	}
	seen := make(map[string]bool, len(want))
	for _, operation := range OperationRegistry() {
		mountedWhen, isAgentOperation := want[operation.OperationID]
		if !isAgentOperation {
			continue
		}
		if seen[operation.OperationID] {
			t.Errorf("duplicate agent operation %q", operation.OperationID)
		}
		seen[operation.OperationID] = true
		if operation.MountedWhen != mountedWhen {
			t.Errorf("%s MountedWhen = %q, want %q", operation.OperationID, operation.MountedWhen, mountedWhen)
		}
		if operation.Path == "" || operation.Method == "" || operation.Auth == "" {
			t.Errorf("%s is missing route, method, or authentication metadata", operation.OperationID)
		}
	}
	for operationID := range want {
		if !seen[operationID] {
			t.Errorf("agent operation %q is missing from OperationRegistry", operationID)
		}
	}
}
