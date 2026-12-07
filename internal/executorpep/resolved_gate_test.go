package executorpep

import (
	"context"
	"crypto/sha256"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/EngageGuard/internal/action"
)

type resolvedSources struct {
	order    []string
	cancel   context.CancelFunc
	deny     bool
	expected ExecutorCredential
	onLive   func()
}

func (s *resolvedSources) VerifyResolvedCurrent(_ context.Context, executor ExecutorCredential, permit, attempt string, a action.ActionRequest) error {
	s.order = append(s.order, "live")
	if executor != s.expected || permit != testPermitID || attempt != testAttemptID || a.TenantID != "tenant-a" {
		return ErrLiveDenied
	}
	// A provider must not be able to modify the next provider's action.
	a.Arguments[0] = '!'
	if s.deny {
		return ErrLiveDenied
	}
	if s.cancel != nil {
		s.cancel()
	}
	if s.onLive != nil {
		s.onLive()
	}
	return nil
}

func (s *resolvedSources) InspectResolvedPreEffectLedger(_ context.Context, _, _ string, a action.ActionRequest) error {
	s.order = append(s.order, "ledger")
	if _, err := action.ActionHash(a); err != nil {
		return err
	}
	a.Arguments[0] = '!'
	return nil
}

func expectedExecutorCredential(root, leaf []byte) ExecutorCredential {
	return ExecutorCredential{
		SPIFFEID:        goodExecutorID,
		LeafSHA256:      sha256.Sum256(leaf),
		TrustRootSHA256: sha256.Sum256(root),
	}
}

func resolvedActionFixture() action.ActionRequest {
	return action.ActionRequest{
		SchemaVersion: "action-request.v1", TenantID: "tenant-a", SubjectID: "subject-a",
		ActorID: "actor-a", WorkloadID: "workload-a", AgentID: "agent-a", RunID: "run-a",
		DecisionID: "decision-a", PlanID: "plan-a", PlanHash: strings.Repeat("a", 64), StepID: "step-a",
		OperationID: "10000000-0000-4000-8000-000000000003",
		Capability:  action.ActionCapabilityRef{ID: "workspace.write", Version: "1.0.0", ContractSHA256: strings.Repeat("b", 64)},
		ResourceRef: "workspace-a", Arguments: []byte(`{"path":"docs/output.md","content_sha256":"` + strings.Repeat("c", 64) + `"}`),
		ToolBindingDigest: strings.Repeat("d", 64), PolicyVersion: "policy-7", Audience: "trusted-workspace-executor",
	}
}

func TestResolvedGateFreshExactActionAndCancellation(t *testing.T) {
	ca := issueTestCA(t)
	peer := verifiedPeer(t, ca, goodExecutorID)
	binding := ResolvedBinding{
		Binding:           Binding{ExecutorSPIFFEID: goodExecutorID, TenantID: "tenant-a", Audience: "trusted-workspace-executor", ClientRoot: ca.cert},
		ToolBindingDigest: resolvedActionFixture().ToolBindingDigest,
	}
	for _, tc := range []struct {
		name   string
		cancel bool
		deny   bool
		want   []string
		err    error
	}{
		{"success", false, false, []string{"live", "ledger", "live", "ledger"}, nil},
		{"cancel", true, false, []string{"live"}, ErrUnavailable},
		{"deny", false, true, []string{"live"}, ErrBlocked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			s := &resolvedSources{deny: tc.deny, expected: expectedExecutorCredential(ca.cert.Raw, peer.PeerCertificates[0].Raw)}
			if tc.cancel {
				s.cancel = cancel
			}
			g, err := NewResolvedGate(binding, s, s, activeCredentialFixture{})
			if err != nil {
				t.Fatal(err)
			}
			a := resolvedActionFixture()
			before, err := action.ActionHash(a)
			if err != nil {
				t.Fatal(err)
			}
			err = g.Check(ctx, peer, testPermitID, testAttemptID, a)
			if !errors.Is(err, tc.err) || !reflect.DeepEqual(s.order, tc.want) {
				t.Fatalf("unexpected outcome %v, reads %v", err, s.order)
			}
			after, err := action.ActionHash(a)
			if err != nil || before != after {
				t.Fatal("authority mutated caller's resolved action")
			}
		})
	}
}

func TestResolvedGateRejectsIdentityAndMissingSources(t *testing.T) {
	ca := issueTestCA(t)
	binding := ResolvedBinding{
		Binding:           Binding{ExecutorSPIFFEID: goodExecutorID, TenantID: "tenant-a", Audience: "trusted-workspace-executor", ClientRoot: ca.cert},
		ToolBindingDigest: resolvedActionFixture().ToolBindingDigest,
	}
	s := &resolvedSources{}
	var nilSources *resolvedSources
	if _, err := NewResolvedGate(binding, nilSources, s, activeCredentialFixture{}); !errors.Is(err, ErrUnavailable) {
		t.Fatal("typed nil ledger accepted")
	}
	if _, err := NewResolvedGate(binding, s, nil, activeCredentialFixture{}); !errors.Is(err, ErrUnavailable) {
		t.Fatal("missing live authority accepted")
	}
	if _, err := NewResolvedGate(binding, s, s, nil); !errors.Is(err, ErrUnavailable) {
		t.Fatal("missing credential authority accepted")
	}
	var nilCredential *activeCredentialFixture
	if _, err := NewResolvedGate(binding, s, s, nilCredential); !errors.Is(err, ErrUnavailable) {
		t.Fatal("typed nil credential authority accepted")
	}
	for _, digest := range []string{"", strings.Repeat("D", 64), strings.Repeat("d", 63), strings.Repeat("g", 64)} {
		bad := binding
		bad.ToolBindingDigest = digest
		if _, err := NewResolvedGate(bad, s, s, activeCredentialFixture{}); !errors.Is(err, ErrUnavailable) {
			t.Fatal("missing or malformed operator tool binding accepted")
		}
	}
	g, err := NewResolvedGate(binding, s, s, activeCredentialFixture{})
	if err != nil {
		t.Fatal(err)
	}
	peer := verifiedPeer(t, ca, goodExecutorID)
	for _, mutate := range []func(*action.ActionRequest){
		func(a *action.ActionRequest) { a.TenantID = "tenant-b" },
		func(a *action.ActionRequest) { a.Audience = "other-executor" },
		func(a *action.ActionRequest) { a.ToolBindingDigest = strings.Repeat("e", 64) },
		func(a *action.ActionRequest) { a.OperationID = "not-a-uuid" },
		func(a *action.ActionRequest) { a.Arguments = []byte(`{"path":"x","path":"y"}`) },
	} {
		a := resolvedActionFixture()
		mutate(&a)
		if err := g.Check(context.Background(), peer, testPermitID, testAttemptID, a); !errors.Is(err, ErrBlocked) {
			t.Fatalf("invalid action accepted: %v", err)
		}
	}
	if err := g.Check(context.Background(), nil, testPermitID, testAttemptID, resolvedActionFixture()); !errors.Is(err, ErrBlocked) {
		t.Fatal("missing mTLS accepted")
	}
	if len(s.order) != 0 {
		t.Fatal("invalid input reached authorities")
	}
}

// activeCredentialFixture is test-only; it is not an independent registry.
type activeCredentialFixture struct{}

func (activeCredentialFixture) ReadCurrentCredential(_ context.Context, scope CredentialScope) (CredentialObservation, error) {
	return CredentialObservation{Scope: scope, Revision: 1, ValidUntil: time.Now().Add(25 * time.Second)}, nil
}
