package swagger

import "testing"

func TestClusterAutomationOperationsAreDocumentedAsOperatorAPIs(t *testing.T) {
	want := map[string]string{
		"GET /server/cluster/identity":             "getClusterIdentity",
		"POST /server/{adminPath}/nodes/join":      "joinClusterNode",
		"PUT /server/{adminPath}/nodes/api-key":    "setClusterAPIKey",
		"DELETE /server/{adminPath}/nodes/api-key": "removeClusterAPIKey",
	}
	for _, operation := range OperationRegistry() {
		key := operation.Method + " " + operation.Path
		if operationID, exists := want[key]; exists {
			if operation.OperationID != operationID {
				t.Errorf("%s operation ID=%q, want %q", key, operation.OperationID, operationID)
			}
			if operation.Auth != "operator" {
				t.Errorf("%s auth=%q, want operator", key, operation.Auth)
			}
			delete(want, key)
		}
	}
	for route := range want {
		t.Errorf("OpenAPI operation %s is missing", route)
	}
}
