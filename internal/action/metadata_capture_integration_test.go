package action

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestMetadataCaptureSubmissionAndResolvedHash(t *testing.T) {
	resource, arguments := validMetadataFixture()
	raw, _ := json.Marshal(arguments)
	resolved := validActionRequest()
	resolved.Capability.ID = metadataCaptureID
	resolved.Capability.Version = metadataCaptureVersion
	resolved.ResourceRef = resource
	resolved.Arguments = raw
	submission := ActionSubmission{
		SchemaVersion: "action-submission.v1",
		RunID:         resolved.RunID,
		DecisionID:    resolved.DecisionID,
		PlanID:        resolved.PlanID,
		PlanHash:      resolved.PlanHash,
		StepID:        resolved.StepID,
		Capability:    ActionCapabilitySelector{ID: metadataCaptureID, Version: metadataCaptureVersion},
		ResourceRef:   resource,
		Arguments:     raw,
	}
	wire, _ := json.Marshal(submission)
	if _, err := ParseActionSubmission(wire); err != nil {
		t.Fatal(err)
	}
	approved, err := ActionHash(resolved)
	if err != nil {
		t.Fatal(err)
	}
	arguments["candidate_digest"] = "sha256:" + strings.Repeat("e", 64)
	resolved.Arguments, _ = json.Marshal(arguments)
	if ApprovalMatchesActionHash(approved, resolved) {
		t.Fatal("changed candidate reused approval")
	}
	for _, invalid := range []string{
		strings.TrimSuffix(string(raw), "}") + `,"token":"forged"}`,
		strings.TrimSuffix(string(raw), "}") + `,"dataset_urn":"urn:li:dataset:(other)"}`,
		`{"dataset_urn":null}`,
	} {
		resolved.Arguments = []byte(invalid)
		submission.Arguments = []byte(invalid)
		if _, err := ActionHash(resolved); err == nil {
			t.Fatal("invalid metadata arguments hashed")
		}
		if err := submission.Validate(); err == nil {
			t.Fatal("invalid metadata submission accepted")
		}
	}
}

// TestMetadataCaptureSharedPythonVector pins the metadata all-string subset
// consumed by Data Agent. Fixture values are not production authority.
func TestMetadataCaptureSharedPythonVector(t *testing.T) {
	resolved := validActionRequest()
	resolved.Capability.ID = metadataCaptureID
	resolved.Capability.Version = metadataCaptureVersion
	resolved.TenantID = "tenant-a"
	resolved.OperationID = "00000000-0000-4000-8000-000000000001"
	resolved.Audience = "data-agent"
	resolved.ToolBindingDigest = strings.Repeat("e", 64)
	resolved.ResourceRef = "datahub-source.98ecf21ec6a24af5d71c176a9a3f07e312e92d01e70e47fae9be562186e8d640"
	_, arguments := validMetadataFixture()
	resolved.Arguments, _ = json.Marshal(arguments)
	got, err := ActionHash(resolved)
	if err != nil {
		t.Fatal(err)
	}
	const expected = "8d3409cee98a351f1ec1765905e8540d31f9564dffef112435fa14033ff5db4c"
	if got != expected {
		t.Fatalf("metadata ActionHash got %s, want %s", got, expected)
	}
}
