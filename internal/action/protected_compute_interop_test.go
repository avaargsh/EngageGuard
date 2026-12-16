//go:build computeinterop

package action

import (
	"encoding/json"
	"os"
	"testing"
)

// TestPinnedCCPComputeInterop consumes output from the actual CCP candidate
// constructors. Expected values are fixed independently from the documented
// synthetic input, not populated from the producer output.
func TestPinnedCCPComputeInterop(t *testing.T) {
	raw, err := os.ReadFile(os.Getenv("CCP_COMPUTE_INTEROP_OUTPUT"))
	if err != nil {
		t.Fatal(err)
	}
	type vector struct {
		Tenant string `json:"tenant"`
		Run    string `json:"run"`
		ComputeIntentBinding
	}
	var vectors []vector
	if err := json.Unmarshal(raw, &vectors); err != nil || len(vectors) != 2 {
		t.Fatalf("expected two producer vectors: %v", err)
	}
	for i, tc := range []struct {
		kind, capability, digest, correlation string
	}{
		{"CREATE", ProposedComputeCreateCapability, "sha256:a4162487e10da2be52364c9b5e7aa74d771040eb83608999733abd5ff618db02", "workload-create:a054fe302afa64d89180c98b7dea1dc60408ed9241ae3ae07c3187874b4f24a2"},
		{"DELETE", ProposedComputeDeleteCapability, "sha256:925eb6bc3bb0aabecfa6dd2a6e642f77d884d83c7d2b9de9339fd20a6ce53777", "workload-delete:441851e2d361f92f77e89ea1da009266c1b6ea1c4dcc3d6faa2c75af7e6b6aa9"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			expected := ComputeIntentBinding{
				ProjectID:            "project-001",
				OwnerService:         "agent-runtime",
				OwnerResourceType:    "run",
				OwnerResourceID:      "run-001",
				CallerSubject:        "spiffe://cluster.local/ns/agent-runtime/sa/runtime",
				OperationKind:        tc.kind,
				RequestDigest:        tc.digest,
				OperationCorrelation: tc.correlation,
			}
			got := vectors[i]
			if got.Tenant != "tenant-001" || got.Run != "run-001" || got.ComputeIntentBinding != expected {
				t.Fatal("CCP producer output drifted from independently fixed fixture")
			}
			a := validActionRequest()
			a.TenantID, a.RunID = "tenant-001", "run-001"
			a.Capability.ID, a.Audience = tc.capability, proposedComputeAudience
			a.ResourceRef = "agent-runtime/run/run-001"
			a.Arguments, err = json.Marshal(expected)
			if err != nil {
				t.Fatal(err)
			}
			hash, err := CompareProposedComputeBinding(a, got.Tenant, got.Run, got.ComputeIntentBinding)
			if err != nil || !validSHA256(hash) {
				t.Fatalf("producer/consumer mismatch: %v", err)
			}
			changed := got.ComputeIntentBinding
			changed.OperationCorrelation = vectors[1-i].OperationCorrelation
			if hash, err := CompareProposedComputeBinding(a, got.Tenant, got.Run, changed); err == nil || hash != "" {
				t.Fatal("cross-operation correlation accepted")
			}
			changed = got.ComputeIntentBinding
			changed.RequestDigest = vectors[1-i].RequestDigest
			if hash, err := CompareProposedComputeBinding(a, got.Tenant, got.Run, changed); err == nil || hash != "" {
				t.Fatal("cross-operation digest accepted")
			}
		})
	}
}
