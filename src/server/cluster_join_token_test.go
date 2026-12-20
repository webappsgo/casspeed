package server

import "testing"

func TestNormalizeClusterJoinHostname(t *testing.T) {
	tests := []struct {
		input string
		want  string
		valid bool
	}{
		{input: "Node2.Example.Test", want: "node2.example.test", valid: true},
		{input: "worker-1", want: "worker-1", valid: true},
		{input: "", valid: false},
		{input: "node.example.test:443", valid: false},
		{input: "https://node.example.test", valid: false},
		{input: "127.0.0.1", valid: false},
		{input: "bad_name.example.test", valid: false},
		{input: "-node.example.test", valid: false},
	}
	for _, test := range tests {
		got, valid := normalizeClusterJoinHostname(test.input)
		if valid != test.valid || got != test.want {
			t.Errorf("normalizeClusterJoinHostname(%q) = (%q, %t), want (%q, %t)", test.input, got, valid, test.want, test.valid)
		}
	}
}
