package executorpep

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/avaargsh/EngageGuard/internal/action"
)

func TestMetadataCaptureResolvedGate(t *testing.T) {
	ca := issueTestCA(t)
	peer := verifiedPeer(t, ca, goodExecutorID)
	a := resolvedActionFixture()
	binding := ResolvedBinding{
		Binding:           Binding{ExecutorSPIFFEID: goodExecutorID, TenantID: "tenant-a", Audience: "data-agent", ClientRoot: ca.cert},
		ToolBindingDigest: a.ToolBindingDigest,
	}
	a.Capability.ID = "data.metadata.lineage.capture"
	a.Capability.Version = "0.1.0"
	a.Audience = binding.Audience
	a.ResourceRef = "datahub-source." + strings.Repeat("a", 64)
	a.Arguments = []byte(`{"dataset_urn":"urn:li:dataset:(urn:li:dataPlatform:postgres,finance.finance.sales,PROD)","snapshot_digest":"sha256:` + strings.Repeat("b", 64) + `","candidate_digest":"sha256:` + strings.Repeat("c", 64) + `","enrollment_digest":"sha256:` + strings.Repeat("d", 64) + `"}`)
	s := &resolvedSources{expected: expectedExecutorCredential(ca.cert.Raw, peer.PeerCertificates[0].Raw)}
	g, err := NewResolvedGate(binding, s, s, activeCredentialFixture{})
	if err != nil {
		t.Fatal(err)
	}
	if err := g.Check(context.Background(), peer, testPermitID, testAttemptID, a); err != nil {
		t.Fatalf("valid metadata action rejected: %v", err)
	}
	if !reflect.DeepEqual(s.order, []string{"live", "ledger", "live", "ledger"}) {
		t.Fatalf("unexpected authority order: %v", s.order)
	}
	for _, mutate := range []func(*action.ActionRequest){
		func(a *action.ActionRequest) { a.Capability.Version = "0.2.0" },
		func(a *action.ActionRequest) { a.ResourceRef = "datahub-source/other" },
		func(a *action.ActionRequest) { a.Arguments = []byte(`{"dataset_urn":"urn:li:dataset:(other)"}`) },
		func(a *action.ActionRequest) { a.SubjectID = "user-界" },
		func(a *action.ActionRequest) { a.Audience = "other-executor" },
	} {
		changed := a
		mutate(&changed)
		s.order = nil
		if err := g.Check(context.Background(), peer, testPermitID, testAttemptID, changed); !errors.Is(err, ErrBlocked) {
			t.Fatalf("invalid metadata action reached preflight: %v", err)
		}
		if len(s.order) != 0 {
			t.Fatal("invalid metadata action reached authority sources")
		}
	}
}
