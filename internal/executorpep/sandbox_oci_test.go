package executorpep

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/avaargsh/EngageGuard/internal/action"
)

func TestOCIStartGateRejectsWrongAudienceAndInvalidObjectBeforeReads(t *testing.T) {
	ca := issueTestCA(t)
	peer := verifiedPeer(t, ca, goodExecutorID)
	a := resolvedActionFixture()
	b := action.OCIStartBinding{
		RuntimeAttemptID: "attempt-1", SandboxUID: "sandbox-1", CommandID: "command-1",
		RequestDigest: "sha256:" + strings.Repeat("1", 64), EngineID: "engine-1",
		ContainerID: strings.Repeat("2", 64), ImageID: "sha256:" + strings.Repeat("3", 64),
		ExecutionSpecDigest: "sha256:" + strings.Repeat("4", 64),
	}
	var err error
	a.Arguments, err = json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	a.Capability.ID = action.SandboxOCIStartCapability
	a.Capability.Version = action.SandboxOCIStartVersion
	a.ResourceRef = b.ResourceRef()
	a.Audience = action.SandboxOCIStartAudience
	s := &resolvedSources{expected: expectedExecutorCredential(ca.cert.Raw, peer.PeerCertificates[0].Raw)}
	workspaceGate, err := NewResolvedGate(ResolvedBinding{
		Binding: Binding{
			ExecutorSPIFFEID: goodExecutorID, TenantID: a.TenantID,
			Audience: "trusted-workspace-executor", ClientRoot: ca.cert,
		},
		ToolBindingDigest: a.ToolBindingDigest,
	}, s, s, activeCredentialFixture{})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := workspaceGate.Check(ctx, peer, testPermitID, testAttemptID, a); !errors.Is(err, ErrBlocked) {
		t.Fatalf("workspace executor accepted OCI start: %v", err)
	}
	sandboxGate, err := NewResolvedGate(ResolvedBinding{
		Binding: Binding{
			ExecutorSPIFFEID: goodExecutorID, TenantID: a.TenantID,
			Audience: action.SandboxOCIStartAudience, ClientRoot: ca.cert,
		},
		ToolBindingDigest: a.ToolBindingDigest,
	}, s, s, activeCredentialFixture{})
	if err != nil {
		t.Fatal(err)
	}
	bad := a
	bad.ResourceRef = "mutable-container-name"
	if err := sandboxGate.Check(ctx, peer, testPermitID, testAttemptID, bad); !errors.Is(err, ErrBlocked) {
		t.Fatalf("ambiguous resource passed Sandbox preflight: %v", err)
	}
	if len(s.order) != 0 {
		t.Fatalf("invalid Sandbox action reached authority reads: %v", s.order)
	}
	if err := sandboxGate.Check(ctx, peer, testPermitID, testAttemptID, a); err != nil {
		t.Fatalf("valid binding failed necessary-only preflight: %v", err)
	}
	if !reflect.DeepEqual(s.order, []string{"live", "ledger", "live", "ledger"}) {
		t.Fatalf("unexpected source read sequence: %v", s.order)
	}
}
