package admission

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/EngageGuard/internal/action"
)

// The barrier is strictly test-side: only after the real ACP capability
// read succeeds can the isolated controller revoke the Runtime reader ACL.
type liveComposedCapabilityBarrier struct {
	client  *ACPCapabilityClient
	dir     string
	runID   string
	reached bool
}

func waitLiveComposedMarker(ctx context.Context, dir, name, runID string) error {
	for {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err == nil {
			if string(raw) != runID {
				return ErrAuthorityUnavailable
			}
			return nil
		}
		if !os.IsNotExist(err) {
			return ErrAuthorityUnavailable
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func (b *liveComposedCapabilityBarrier) VerifyCapabilityAccess(ctx context.Context, principal Principal, snapshot RunSafetySnapshot, submission action.ActionSubmission) error {
	if err := b.client.VerifyCapabilityAccess(ctx, principal, snapshot, submission); err != nil {
		return err
	}
	if b.reached || snapshot.RunID != b.runID || submission.RunID != b.runID {
		return ErrAuthorityUnavailable
	}
	b.reached = true
	if err := os.WriteFile(filepath.Join(b.dir, "postflight-capability-verified"), []byte(b.runID), 0600); err != nil {
		return err
	}
	return waitLiveComposedMarker(ctx, b.dir, "postflight-execution-acl-revoked", b.runID)
}

// Observe the actual Runtime execution client, without replacing its result.
type liveComposedExecutionProbe struct {
	client *RuntimeGuardExecutionAuthorityClient
	calls  int
	first  error
	last   error
}

func (p *liveComposedExecutionProbe) GetGuardExecutionAuthority(ctx context.Context, tenant, runID, turnID string) (RuntimeExecutionAuthoritySnapshot, error) {
	got, err := p.client.GetGuardExecutionAuthority(ctx, tenant, runID, turnID)
	p.calls++
	if p.calls == 1 {
		p.first = err
	}
	p.last = err
	return got, err
}

// The external test driver requires four independently authenticated live
// read endpoints. In particular, Runtime Attempt/Turn cannot be replaced
// by Decision's selector receipt or by a SQL fixture in this process.
// The caller must provision the same Run on all four authorities.
func TestExternalLiveComposedRunVerifier(t *testing.T) {
	if os.Getenv("GUARD_EXTERNAL_LIVE_COMPOSED") != "1" {
		t.Skip("source-pinned four-authority integration only")
	}
	required := func(name string) string {
		t.Helper()
		value := os.Getenv("GUARD_COMPOSED_" + name)
		if value == "" {
			t.Fatalf("missing external authority configuration: GUARD_COMPOSED_%s", name)
		}
		return value
	}
	type endpoint struct {
		origin, peer string
		roots        *x509.CertPool
		cert         tls.Certificate
	}
	load := func(name string) endpoint {
		t.Helper()
		cert, err := tls.LoadX509KeyPair(required(name+"_CERT"), required(name+"_KEY"))
		if err != nil {
			t.Fatalf("%s client certificate unavailable", name)
		}
		pem, err := os.ReadFile(required(name + "_ROOTS"))
		roots := x509.NewCertPool()
		if err != nil || !roots.AppendCertsFromPEM(pem) {
			t.Fatalf("%s trust anchors unavailable", name)
		}
		return endpoint{origin: required(name + "_ORIGIN"), peer: required(name + "_PEER"), roots: roots, cert: cert}
	}
	tenant, runID := required("TENANT"), required("RUN")
	runtime, execution, decision, acp := load("RUNTIME"), load("EXECUTION"), load("DECISION"), load("ACP")
	runClient, err := NewRuntimeRunSafetyClient(runtime.origin, runtime.peer, tenant, runtime.roots, runtime.cert)
	if err != nil {
		t.Fatal(err)
	}
	defer runClient.CloseIdleConnections()
	executionClient, err := NewRuntimeGuardExecutionAuthorityClient(execution.origin, execution.peer, tenant, execution.roots, execution.cert)
	if err != nil {
		t.Fatal(err)
	}
	defer executionClient.CloseIdleConnections()
	decisionClient, err := NewDecisionPlanClient(decision.origin, decision.peer, tenant, decision.roots, decision.cert)
	if err != nil {
		t.Fatal(err)
	}
	defer decisionClient.CloseIdleConnections()
	capabilityClient, err := NewACPCapabilityClient(acp.origin, acp.peer, tenant, acp.roots, acp.cert)
	if err != nil {
		t.Fatal(err)
	}
	defer capabilityClient.CloseIdleConnections()
	expect := required("EXPECT")
	if expect != "verified" && expect != "revoked" && expect != "postflight" {
		t.Fatal("unsupported four-authority phase")
	}
	var capability CapabilityAuthority = capabilityClient
	var executionAuthority RuntimeExecutionAuthority = executionClient
	var barrier *liveComposedCapabilityBarrier
	var probe *liveComposedExecutionProbe
	if expect == "postflight" {
		dir := required("SYNC_DIR")
		if !filepath.IsAbs(dir) {
			t.Fatal("postflight requires an absolute disposable sync directory")
		}
		barrier = &liveComposedCapabilityBarrier{client: capabilityClient, dir: dir, runID: runID}
		capability = barrier
		probe = &liveComposedExecutionProbe{client: executionClient}
		executionAuthority = probe
	}
	verifier, err := NewComposedRunVerifier(runClient, decisionClient, capability, executionAuthority)
	if err != nil {
		t.Fatal(err)
	}
	// The test launcher supplies a principal fixture; these values are not
	// proof of incoming Runtime mTLS authentication. No Guard DB is opened.
	principal := Principal{
		TenantID: tenant, SubjectID: required("SUBJECT"), ActorID: required("ACTOR"),
		WorkloadID: required("WORKLOAD"), ServiceID: "agent-runtime",
	}
	submission := action.ActionSubmission{
		SchemaVersion: "action-submission.v1", RunID: runID,
		DecisionID: required("DECISION_ID"), PlanID: required("PLAN_ID"),
		PlanHash: required("PLAN_HASH"), StepID: required("STEP_ID"),
		Capability:  action.ActionCapabilitySelector{ID: required("CAP_ID"), Version: required("CAP_VERSION")},
		ResourceRef: required("RESOURCE"), Arguments: json.RawMessage("{}"),
	}
	if err := submission.Validate(); err != nil {
		t.Fatal(err)
	}
	if !validIdentity(principal.SubjectID) || !validIdentity(principal.ActorID) || !validIdentity(principal.WorkloadID) {
		t.Fatal("invalid principal fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	got := verifier.VerifySubmission(ctx, principal, submission)
	switch expect {
	case "verified":
		if got != nil {
			t.Fatalf("real four-authority verifier denied original Step: %v", got)
		}
		bad := submission
		bad.PlanHash = strings.Repeat("f", 64)
		if bad.PlanHash == submission.PlanHash {
			bad.PlanHash = strings.Repeat("e", 64)
		}
		if err := verifier.VerifySubmission(ctx, principal, bad); !errors.Is(err, ErrForbidden) {
			t.Fatalf("forged PlanHash not explicitly denied: %v", err)
		}
		bad = submission
		bad.Capability.ID = "workspace.write"
		if err := verifier.VerifySubmission(ctx, principal, bad); !errors.Is(err, ErrForbidden) {
			t.Fatalf("effectful Step not explicitly denied: %v", err)
		}
		if err := verifier.VerifySubmission(ctx, principal, submission); err != nil {
			t.Fatalf("original Step did not recover after negative probes: %v", err)
		}
		t.Logf("GUARD_LIVE_FOUR_AUTHORITY_CANDIDATE_PASS phase=verified run=%s runtime_run=live decision=live runtime_execution=live acp=live principal=fixture admission_write=false production=false", runID)
	case "postflight":
		if !barrier.reached || probe.calls != 2 || probe.first != nil ||
			!errors.Is(probe.last, ErrAuthorityUnavailable) || !errors.Is(got, ErrAuthorityUnavailable) || ctx.Err() != nil {
			t.Fatalf("postflight did not fail closed on actual execution reader outage: reached=%v calls=%d first=%v last=%v err=%v", barrier.reached, probe.calls, probe.first, probe.last, got)
		}
		if err := os.WriteFile(filepath.Join(barrier.dir, "postflight-denied"), []byte(runID), 0600); err != nil {
			t.Fatal(err)
		}
		if err := waitLiveComposedMarker(ctx, barrier.dir, "postflight-restored", runID); err != nil {
			t.Fatal(err)
		}
		restored, err := NewComposedRunVerifier(runClient, decisionClient, capabilityClient, executionClient)
		if err != nil {
			t.Fatal(err)
		}
		if err := restored.VerifySubmission(ctx, principal, submission); err != nil {
			t.Fatalf("real authority failed to recover after fixture restore: %v", err)
		}
		t.Logf("GUARD_LIVE_FOUR_AUTHORITY_CANDIDATE_PASS phase=postflight run=%s capability=live execution_acl=unavailable fail_closed=true restored=true admission_write=false production=false", runID)
	case "revoked":
		if !errors.Is(got, ErrForbidden) {
			t.Fatalf("revoked same-Run did not return explicit denial: %v", got)
		}
		t.Logf("GUARD_LIVE_FOUR_AUTHORITY_CANDIDATE_PASS phase=revoked run=%s denial=true admission_write=false production=false", runID)
	}
	// Separate, explicitly provisioned candidate ledger, shared by verified
	// and revoked subprocesses. The existing read-only gate stays unchanged.
	if config := os.Getenv("GUARD_COMPOSED_BOUND_CONFIG"); config != "" && expect != "postflight" {
		qualifyLiveComposedBoundAdmission(t, verifier, principal, submission, expect, config)
	}
}
