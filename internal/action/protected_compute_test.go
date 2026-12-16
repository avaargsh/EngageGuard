package action

import (
	"encoding/json"
	"strings"
	"testing"
)

func proposedComputeFixture(t *testing.T) (ActionRequest, ComputeIntentBinding) {
	t.Helper()
	a := validActionRequest()
	a.Capability.ID = ProposedComputeCreateCapability
	a.Audience = proposedComputeAudience
	a.ResourceRef = "agent-runtime/run/" + a.RunID
	b := ComputeIntentBinding{
		ProjectID:            "project-001",
		OwnerService:         "agent-runtime",
		OwnerResourceType:    "run",
		OwnerResourceID:      a.RunID,
		CallerSubject:        "spiffe://cluster.local/ns/agent-runtime/sa/runtime",
		OperationKind:        "CREATE",
		RequestDigest:        "sha256:" + strings.Repeat("d", 64),
		OperationCorrelation: "workload-create:" + strings.Repeat("e", 64),
	}
	var err error
	a.Arguments, err = json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return a, b
}

func TestProposedComputeBindingMatchesExactIndependentIntent(t *testing.T) {
	a, b := proposedComputeFixture(t)
	hash, err := CompareProposedComputeBinding(a, a.TenantID, a.RunID, b)
	expected, hashErr := ActionHash(a)
	if err != nil || hashErr != nil || hash != expected || !validSHA256(hash) {
		t.Fatalf("exact comparison: %v %v", err, hashErr)
	}
	if hash == strings.TrimPrefix(b.RequestDigest, "sha256:") {
		t.Fatal("fixture unexpectedly conflates distinct digest domains")
	}

	a.Capability.ID = ProposedComputeDeleteCapability
	b.OperationKind = "DELETE"
	b.OperationCorrelation = "workload-delete:" + strings.Repeat("f", 64)
	a.Arguments, err = json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	deleteHash, err := CompareProposedComputeBinding(a, a.TenantID, a.RunID, b)
	if err != nil || deleteHash == hash {
		t.Fatalf("delete binding did not produce distinct hash: %v", err)
	}
}

func TestProposedComputeBindingRejectsIndependentIntentDrift(t *testing.T) {
	a, b := proposedComputeFixture(t)
	for _, tc := range []struct {
		name string
		edit func(*ComputeIntentBinding)
	}{
		{"project", func(b *ComputeIntentBinding) { b.ProjectID = "other" }},
		{"owner service", func(b *ComputeIntentBinding) { b.OwnerService = "sandbox-provider" }},
		{"owner type", func(b *ComputeIntentBinding) { b.OwnerResourceType = "sandbox-claim" }},
		{"owner id", func(b *ComputeIntentBinding) { b.OwnerResourceID = "other" }},
		{"caller", func(b *ComputeIntentBinding) { b.CallerSubject = "other" }},
		{"kind", func(b *ComputeIntentBinding) { b.OperationKind = "DELETE" }},
		{"digest", func(b *ComputeIntentBinding) { b.RequestDigest = "sha256:" + strings.Repeat("0", 64) }},
		{"correlation", func(b *ComputeIntentBinding) { b.OperationCorrelation = "workload-create:" + strings.Repeat("0", 64) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := b
			tc.edit(&changed)
			if got, err := CompareProposedComputeBinding(a, a.TenantID, a.RunID, changed); err == nil || got != "" {
				t.Fatal("changed independently observed intent matched")
			}
		})
	}
	if got, err := CompareProposedComputeBinding(a, "other", a.RunID, b); err == nil || got != "" {
		t.Fatal("foreign tenant matched")
	}
	if got, err := CompareProposedComputeBinding(a, a.TenantID, "other", b); err == nil || got != "" {
		t.Fatal("foreign run matched")
	}
}

func TestProposedComputeBindingRejectsMalformedResolvedAction(t *testing.T) {
	a, b := proposedComputeFixture(t)
	for _, tc := range []struct {
		name string
		edit func(*ActionRequest)
	}{
		{"audience", func(a *ActionRequest) { a.Audience = "other" }},
		{"version", func(a *ActionRequest) { a.Capability.Version = "2.0.0" }},
		{"resource", func(a *ActionRequest) { a.ResourceRef = "other" }},
		{"capability", func(a *ActionRequest) { a.Capability.ID = "custom.read" }},
		{"alias", func(a *ActionRequest) {
			a.Arguments = []byte(strings.Replace(string(a.Arguments), "project_id", "PROJECT_ID", 1))
		}},
		{"duplicate", func(a *ActionRequest) {
			a.Arguments = []byte(strings.TrimSuffix(string(a.Arguments), "}") + `,"project_id":"project-001"}`)
		}},
		{"unknown field", func(a *ActionRequest) {
			a.Arguments = []byte(strings.TrimSuffix(string(a.Arguments), "}") + `,"extra":true}`)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := a
			tc.edit(&changed)
			if got, err := CompareProposedComputeBinding(changed, a.TenantID, a.RunID, b); err == nil || got != "" {
				t.Fatal("malformed resolved action matched")
			}
		})
	}
}
