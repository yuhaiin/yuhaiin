package main

import (
	"os"
	"slices"
	"testing"
)

func TestParseOperationsReadsTheEndpointTable(t *testing.T) {
	source, err := os.ReadFile("../../pkg/httpapi/endpoints.go")
	if err != nil {
		t.Fatal(err)
	}
	operations, err := parseOperations(source)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"info", "gateway.workspace.put", "tools.logs", "backup.recovery.import.upload"} {
		if !slices.Contains(operations, want) {
			t.Errorf("%s is missing from %d operations", want, len(operations))
		}
	}
}
