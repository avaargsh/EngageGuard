package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/EngageGuard/internal/action"
	"github.com/avaargsh/EngageGuard/internal/issuer"
)

func acceptedOCIStartIssuer(t *testing.T, store *Store) (*issuer.Service, *permitTestAuthority, action.ActionRequest) {
	t.Helper()
	b := action.OCIStartBinding{
		RuntimeAttemptID:    "run-attempt-1",
		SandboxUID:          "sandbox-1",
		CommandID:           "command-1",
		RequestDigest:       "sha256:" + strings.Repeat("1", 64),
		EngineID:            "engine-1",
		ContainerID:         strings.Repeat("2", 64),
		ImageID:             "sha256:" + strings.Repeat("3", 64),
		ExecutionSpecDigest: "sha256:" + strings.Repeat("4", 64),
	}
	args, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	submission := action.ActionSubmission{
		SchemaVersion: "action-submission.v1", RunID: "run-1", DecisionID: "decision-1",
		PlanID: "plan-1", PlanHash: strings.Repeat("f", 64), StepID: "step-1",
		Capability:  action.ActionCapabilitySelector{ID: action.SandboxOCIStartCapability, Version: action.SandboxOCIStartVersion},
		ResourceRef: b.ResourceRef(), Arguments: args,
	}
	raw, err := json.Marshal(submission)
	if err != nil {
		t.Fatal(err)
	}
	op, created, err := store.Accept(context.Background(), "tenant-a", "oci-start", raw)
	if err != nil || !created {
		t.Fatalf("accept OCI intent: created=%t err=%v", created, err)
	}
	resolved := action.ActionRequest{
		SchemaVersion: "action-request.v1", TenantID: "tenant-a", SubjectID: "verified-subject",
		ActorID: "verified-actor", WorkloadID: "verified-runtime", AgentID: "verified-agent",
		RunID: submission.RunID, DecisionID: submission.DecisionID, PlanID: submission.PlanID,
		PlanHash: submission.PlanHash, StepID: submission.StepID, OperationID: op.OperationID,
		Capability: action.ActionCapabilityRef{
			ID: action.SandboxOCIStartCapability, Version: action.SandboxOCIStartVersion,
			ContractSHA256: strings.Repeat("a", 64),
		},
		ResourceRef: b.ResourceRef(), Arguments: args,
		ToolBindingDigest: strings.Repeat("b", 64), PolicyVersion: "policy-7", Audience: action.SandboxOCIStartAudience,
	}
	hash, err := action.ActionHash(resolved)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	// A deliberately isolated authority fixture exercises the REAL database
	// issuance, claim and recheck. No live provider or approval is simulated
	// as production authority, and no container can start from this test.
	authority := &permitTestAuthority{result: issuer.Authorization{
		TenantID: resolved.TenantID, RunID: resolved.RunID, RuntimeAttemptID: b.RuntimeAttemptID,
		TurnID: "turn-1", ApprovalRef: "approval-1", RiskRevision: "risk-17",
		DecisionID: resolved.DecisionID, PlanID: resolved.PlanID, PlanHash: resolved.PlanHash,
		StepID: resolved.StepID, CapabilityID: resolved.Capability.ID, CapabilityVersion: resolved.Capability.Version,
		CapabilityContractSHA256: resolved.Capability.ContractSHA256, ActionHash: hash,
		ToolBindingDigest: resolved.ToolBindingDigest, PolicyVersion: resolved.PolicyVersion,
		Audience: resolved.Audience, ValidUntil: now.Add(2 * time.Minute),
	}}
	ledger, err := NewPermitIssuerLedger(store)
	if err != nil {
		t.Fatal(err)
	}
	service, err := issuer.New(issuer.Config{
		IssuerIdentity: "spiffe://platform.example/ns/guard/sa/issuer",
		MaxTTL:         5 * time.Minute,
		Now:            func() time.Time { return now },
	}, authority, ledger)
	if err != nil {
		t.Fatal(err)
	}
	return service, authority, resolved
}

func TestOCIStartPermitRejectsAttemptMismatchAndObjectReplacement(t *testing.T) {
	store, db := integrationStore(t)
	ctx := context.Background()
	service, authority, resolved := acceptedOCIStartIssuer(t, store)
	authority.result.RuntimeAttemptID = "other-attempt"
	if got, err := service.Issue(ctx, resolved); !errors.Is(err, issuer.ErrDenied) || got.PermitID != "" {
		t.Fatalf("different Runtime attempt issued Permit: %+v %v", got, err)
	}
	var count int
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM guard_permits WHERE operation_id=$1::uuid", resolved.OperationID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("denied issue persisted %d Permits: %v", count, err)
	}
	b, err := resolved.OCIStartBinding()
	if err != nil {
		t.Fatal(err)
	}
	authority.result.RuntimeAttemptID = b.RuntimeAttemptID
	permit, err := service.Issue(ctx, resolved)
	if err != nil {
		t.Fatal(err)
	}
	if permit.Draft.Values().RuntimeAttemptID != b.RuntimeAttemptID {
		t.Fatal("persisted Permit lost Runtime attempt")
	}
	replaced := resolved
	b.ContainerID = strings.Repeat("5", 64)
	replaced.ResourceRef = b.ResourceRef()
	replaced.Arguments, err = json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ClaimResolvedActionIntent(ctx, permit.PermitID, replaced); !errors.Is(err, ErrPermitMismatch) {
		t.Fatalf("replacement object claimed original Permit: %v", err)
	}
	if err := db.QueryRowContext(ctx, "SELECT count(*) FROM guard_operation_intents WHERE permit_id=$1::uuid", permit.PermitID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("denied claim persisted %d intents: %v", count, err)
	}
	intent, err := store.ClaimResolvedActionIntent(ctx, permit.PermitID, resolved)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ClaimResolvedActionIntent(ctx, permit.PermitID, resolved); !errors.Is(err, ErrPermitAlreadyClaimed) {
		t.Fatalf("duplicate claim did not fence replay: %v", err)
	}
	if err := store.InspectResolvedPreEffectLedger(ctx, permit.PermitID, intent.AttemptID, resolved); err != nil {
		t.Fatalf("exact original pre-effect check: %v", err)
	}
	if err := store.InspectResolvedPreEffectLedger(ctx, permit.PermitID, intent.AttemptID, replaced); !errors.Is(err, ErrPreEffectBlocked) {
		t.Fatalf("replacement object passed pre-effect check: %v", err)
	}
	if _, err := store.MarkDispatchUnknown(ctx, resolved.TenantID, resolved.OperationID, intent.AttemptID, "ACK_LOST"); err != nil {
		t.Fatal(err)
	}
	if err := store.InspectResolvedPreEffectLedger(ctx, permit.PermitID, intent.AttemptID, resolved); !errors.Is(err, ErrPreEffectBlocked) {
		t.Fatalf("UNKNOWN execution accepted for redispatch: %v", err)
	}
}

func TestOCIStartPermitRevocationFencesPreEffect(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	service, _, resolved := acceptedOCIStartIssuer(t, store)
	permit, err := service.Issue(ctx, resolved)
	if err != nil {
		t.Fatal(err)
	}
	intent, err := store.ClaimResolvedActionIntent(ctx, permit.PermitID, resolved)
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := store.RevokeScopedPermit(ctx, resolved.TenantID, permit.PermitID, "sandbox-security-review", "SECURITY_RESPONSE")
	if err != nil || !revoked {
		t.Fatalf("revoke: %t %v", revoked, err)
	}
	if err := store.InspectResolvedPreEffectLedger(ctx, permit.PermitID, intent.AttemptID, resolved); !errors.Is(err, ErrPreEffectBlocked) {
		t.Fatalf("revoked OCI Permit passed pre-effect recheck: %v", err)
	}
}

func TestOCIStartCannotReuseWorkspacePermit(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	workspaceService, _, workspace := acceptedPermitIssuer(t, store)
	permit, err := workspaceService.Issue(ctx, workspace)
	if err != nil {
		t.Fatal(err)
	}
	_, _, sandbox := acceptedOCIStartIssuer(t, store)
	sandbox.OperationID = workspace.OperationID
	if _, err := store.ClaimResolvedActionIntent(ctx, permit.PermitID, sandbox); !errors.Is(err, ErrPermitMismatch) {
		t.Fatalf("workspace Permit accepted for OCI start: %v", err)
	}
	if _, err := store.ClaimResolvedActionIntent(ctx, permit.PermitID, workspace); err != nil {
		t.Fatalf("denied Sandbox claim consumed workspace Permit: %v", err)
	}
}
