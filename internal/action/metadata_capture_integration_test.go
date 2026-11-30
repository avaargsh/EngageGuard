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
