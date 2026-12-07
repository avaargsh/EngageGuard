package admission

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/EngageGuard/internal/action"
)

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
	verifier, err := NewComposedRunVerifier(runClient, decisionClient, capabilityClient, executionClient)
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
	expect := required("EXPECT")
	if expect != "verified" && expect != "revoked" {
		t.Fatal("unsupported phase: verified/revoked only; postflight barrier requires a separate live driver")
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
	case "revoked":
		if !errors.Is(got, ErrForbidden) {
			t.Fatalf("revoked same-Run did not return explicit denial: %v", got)
		}
		t.Logf("GUARD_LIVE_FOUR_AUTHORITY_CANDIDATE_PASS phase=revoked run=%s denial=true admission_write=false production=false", runID)
	}
}
