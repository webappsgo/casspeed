package swagger

import (
	"encoding/json"
	"testing"
)

func TestComplianceReportOpenAPIContract(t *testing.T) {
	var create, read Operation
	for _, operation := range adminOperations() {
		switch operation.OperationID {
		case "createAdminComplianceReport":
			create = operation
		case "getAdminComplianceReport":
			read = operation
		}
	}
	if create.OperationID == "" || create.RequestBody["required"] != false {
		t.Fatalf("create report contract = %#v", create)
	}
	for _, status := range []string{"200", "202", "404", "500"} {
		if _, ok := read.Responses[status]; !ok {
			t.Errorf("read report contract is missing %s response", status)
		}
	}

	var document map[string]any
	if err := json.Unmarshal(embeddedOpenAPISpec, &document); err != nil {
		t.Fatalf("decode embedded OpenAPI document: %v", err)
	}
	paths := document["paths"].(map[string]any)
	createPath := paths["/server/{adminPath}/compliance/report"].(map[string]any)
	createOperation := createPath["post"].(map[string]any)
	requestBody := createOperation["requestBody"].(map[string]any)
	if requestBody["required"] != false {
		t.Fatalf("embedded create report request body required = %#v", requestBody["required"])
	}
	readPath := paths["/server/{adminPath}/compliance/report/{report_id}"].(map[string]any)
	readOperation := readPath["get"].(map[string]any)
	responses := readOperation["responses"].(map[string]any)
	for _, status := range []string{"200", "202", "404", "500"} {
		if _, ok := responses[status]; !ok {
			t.Errorf("embedded read report contract is missing %s response", status)
		}
	}
	response200 := responses["200"].(map[string]any)
	content := response200["content"].(map[string]any)
	jsonContent := content["application/json"].(map[string]any)
	schema := jsonContent["schema"].(map[string]any)
	properties := schema["properties"].(map[string]any)
	for _, field := range []string{"id", "generated_at", "standards", "scores", "findings"} {
		if _, exists := properties[field]; !exists {
			t.Errorf("embedded ComplianceReport schema is missing %q", field)
		}
	}
}
