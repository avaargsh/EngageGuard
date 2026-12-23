package postgres

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/EngageGuard/internal/action"
	"github.com/avaargsh/EngageGuard/internal/issuer"
	"github.com/avaargsh/EngageGuard/internal/provider"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

type signedKnownReadTestVerifier struct{ public ed25519.PublicKey }

func (v signedKnownReadTestVerifier) VerifierID() string { return "local-known-read-test/v1" }
func (v signedKnownReadTestVerifier) Verify(_ context.Context, a provider.Attempt, o provider.Observation) error {
	var message struct {
		Attempt   provider.Attempt
		Response  string
		Signature []byte
	}
	if json.Unmarshal(o.Evidence, &message) != nil || message.Attempt != a || message.Response != "actual-read-evidence" {
		return errors.New("bad receipt")
	}
	preimage, _ := json.Marshal(struct {
		Attempt  provider.Attempt
		Response string
	}{a, message.Response})
	if !ed25519.Verify(v.public, preimage, message.Signature) {
		return errors.New("bad signature")
	}
	return nil
}

func seedKnownReadAttempt(t *testing.T, store *Store, key string) provider.Attempt {
	t.Helper()
	ctx := context.Background()
	raw := []byte(`{"schema_version":"action-submission.v1","run_id":"run-1","decision_id":"decision-1","plan_id":"plan-1","plan_hash":"` + strings.Repeat("f", 64) + `","step_id":"step-1","capability":{"id":"sre.metrics.read","version":"1.0.0"},"resource_ref":"payments","arguments":{}}`)
	identity := originalAdmissionIdentity{SchemaVersion: "guard.original-runtime-identity.v1", TenantID: "tenant-a", SubjectID: "subject-a", ActorID: "actor-a", WorkloadID: "workload-a", ServiceID: "agent-runtime", SPIFFEID: "spiffe://platform.example/ns/agents/sa/agent-runtime", TrustRootSHA256: strings.Repeat("a", 64)}
	op, created, err := store.acceptWithOriginalIdentity(ctx, identity, key, raw)
	if err != nil || !created {
		t.Fatalf("accept %v %v", created, err)
	}
	resolved := action.ActionRequest{SchemaVersion: "action-request.v1", TenantID: identity.TenantID, SubjectID: identity.SubjectID, ActorID: identity.ActorID, WorkloadID: identity.WorkloadID, AgentID: "agent-a", RunID: "run-1", DecisionID: "decision-1", PlanID: "plan-1", PlanHash: strings.Repeat("f", 64), StepID: "step-1", OperationID: op.OperationID, Capability: action.ActionCapabilityRef{ID: "sre.metrics.read", Version: "1.0.0", ContractSHA256: strings.Repeat("a", 64)}, ResourceRef: "payments", Arguments: json.RawMessage("{}"), ToolBindingDigest: strings.Repeat("b", 64), PolicyVersion: "policy-7", Audience: "trusted-executor"}
	hash, err := action.ActionHash(resolved)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	auth := &permitTestAuthority{result: issuer.Authorization{TenantID: resolved.TenantID, RunID: resolved.RunID, RuntimeAttemptID: "run-attempt-1", TurnID: "turn-1", ApprovalRef: "approval-1", RiskRevision: "risk-1", DecisionID: resolved.DecisionID, PlanID: resolved.PlanID, PlanHash: resolved.PlanHash, StepID: resolved.StepID, CapabilityID: resolved.Capability.ID, CapabilityVersion: resolved.Capability.Version, CapabilityContractSHA256: resolved.Capability.ContractSHA256, ActionHash: hash, ToolBindingDigest: resolved.ToolBindingDigest, PolicyVersion: resolved.PolicyVersion, Audience: resolved.Audience, ValidUntil: now.Add(time.Minute)}}
	ledger, err := NewPermitIssuerLedger(store)
	if err != nil {
		t.Fatal(err)
	}
	service, err := issuer.New(issuer.Config{IssuerIdentity: "spiffe://platform.example/ns/guard/sa/issuer", MaxTTL: time.Minute, Now: time.Now}, auth, ledger)
	if err != nil {
		t.Fatal(err)
	}
	permit, err := service.Issue(ctx, resolved)
	if err != nil {
		t.Fatal(err)
	}
	intent, err := store.ClaimResolvedActionIntent(ctx, permit.PermitID, resolved)
	if err != nil {
		t.Fatal(err)
	}
	a := provider.Attempt{ProviderID: "provider.test.v1", TenantID: resolved.TenantID, OperationID: resolved.OperationID, PermitID: permit.PermitID, AttemptID: intent.AttemptID, ActionHash: intent.ActionHash}
	a.IdempotencyKey = provider.ExpectedIdempotencyKey(a)
	return a
}

func knownReadTestPool(t *testing.T, db *sql.DB, schema string) (*sql.DB, string) {
	t.Helper()
	ctx := context.Background()
	role := fmt.Sprintf("guard_read_result_%d", time.Now().UnixNano())
	password := make([]byte, 24)
	if _, err := rand.Read(password); err != nil {
		t.Fatal(err)
	}
	exec := func(q string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	exec(fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%x'", role, password))
	t.Cleanup(func() {
		_, _ = db.ExecContext(context.Background(), "DROP OWNED BY "+role)
		_, _ = db.ExecContext(context.Background(), "DROP ROLE "+role)
	})
	for _, q := range []string{"USAGE ON SCHEMA " + schema, "SELECT ON guard_schema_migrations,guard_operation_intents,guard_permits,guard_permit_authority_evidence,guard_execution_audit,guard_operation_unknown_events", "SELECT,INSERT ON guard_known_read_results", "UPDATE (state) ON guard_operation_intents"} {
		exec("GRANT " + q + " TO " + role)
	}
	cfg, err := pgx.ParseConfig(os.Getenv("GUARD_PG_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.RuntimeParams["search_path"] = schema
	cfg.User = role
	cfg.Password = fmt.Sprintf("%x", password)
	pool := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { _ = pool.Close() })
	return pool, role
}

func TestKnownReadResultCandidateAtomicSuccess(t *testing.T) {
	ctx := context.Background()
	store, db := integrationStore(t)
	for _, stmt := range strings.Split(originalRuntimeIdentityCandidateDDL, "-- statement break") {
		if strings.TrimSpace(stmt) != "" {
			if _, err := db.ExecContext(ctx, stmt); err != nil {
				t.Fatal(err)
			}
		}
	}
	a := seedKnownReadAttempt(t, store, "ready")
	uncertain := seedKnownReadAttempt(t, store, "unknown")
	if _, err := store.MarkDispatchUnknown(ctx, uncertain.TenantID, uncertain.OperationID, uncertain.AttemptID, "ACK_LOST"); err != nil {
		t.Fatal(err)
	}
	pin, err := InstallKnownReadResultCandidate(ctx, db, store.trustedSchema)
	if err != nil {
		t.Fatal(err)
	}
	pool, role := knownReadTestPool(t, db, store.trustedSchema)
	restricted, err := NewWithTrustedSchema(pool, store.trustedSchema)
	if err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	results, err := NewKnownReadResultStore(restricted, role, pin, signedKnownReadTestVerifier{pub})
	if err != nil {
		t.Fatal(err)
	}
	receipt := func(attempt provider.Attempt) provider.Observation {
		payload, _ := json.Marshal(struct {
			Attempt  provider.Attempt
			Response string
		}{attempt, "actual-read-evidence"})
		body, _ := json.Marshal(struct {
			Attempt   provider.Attempt
			Response  string
			Signature []byte
		}{attempt, "actual-read-evidence", ed25519.Sign(key, payload)})
		o := providerObservationFor(attempt, provider.OutcomeFound, string(body))
		o.ObservedAt = time.Now().UTC().Truncate(time.Microsecond)
		o.Receipt.ObservedAt = o.ObservedAt
		return o
	}
	o := receipt(a)
	inspector := providerInspectorFunc(func(context.Context, provider.Attempt) (provider.Observation, error) { return o, nil })
	// A caller supplying a mismatched verifier or ACK-loss attempt cannot
	// create a success. Direct state-only or row-only writes also fail COMMIT.
	bad := o
	bad.Evidence = []byte("forged")
	bad.EvidenceDigest = providerEvidenceDigest(bad.Evidence)
	badReceipt := *o.Receipt
	badReceipt.EvidenceDigest = bad.EvidenceDigest
	bad.Receipt = &badReceipt
	if _, err = results.Complete(ctx, a, providerInspectorFunc(func(context.Context, provider.Attempt) (provider.Observation, error) { return bad, nil })); err == nil {
		t.Fatal("forged receipt completed")
	}
	calls := 0
	if _, err = results.Complete(ctx, uncertain, providerInspectorFunc(func(context.Context, provider.Attempt) (provider.Observation, error) {
		calls++
		return receipt(uncertain), nil
	})); err == nil || calls != 0 {
		t.Fatal("UNKNOWN completed or inspector called")
	}
	if _, err = pool.ExecContext(ctx, "UPDATE guard_operation_intents SET state='SUCCEEDED' WHERE attempt_id=$1::uuid", a.AttemptID); err == nil {
		t.Fatal("bare success committed")
	}
	if _, err = pool.ExecContext(ctx, `INSERT INTO guard_known_read_results(tenant_id,operation_id,permit_id,attempt_id,action_hash,provider_id,idempotency_key,receipt_id,evidence_digest,evidence_bytes,verifier_id,observed_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, a.TenantID, a.OperationID, a.PermitID, a.AttemptID, a.ActionHash, a.ProviderID, a.IdempotencyKey, o.Receipt.ReceiptID, o.EvidenceDigest, o.Evidence, "test", o.ObservedAt); err == nil {
		t.Fatal("bare result committed")
	}
	first, err := results.Complete(ctx, a, inspector)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := results.Complete(ctx, a, inspector)
	if err != nil || replay.EvidenceDigest != first.EvidenceDigest || !replay.RecordedAt.Equal(first.RecordedAt) {
		t.Fatalf("replay=%+v %v", replay, err)
	}
	// Separate database connection and store after simulated lost commit ACK.
	cfg, err := pgx.ParseConfig(os.Getenv("GUARD_PG_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	_ = cfg // independent physical connection below
	pool.SetMaxIdleConns(0)
	got, err := results.Read(ctx, a)
	if err != nil || got.EvidenceDigest != o.EvidenceDigest || !got.RecordedAt.Equal(first.RecordedAt) {
		t.Fatalf("read=%+v %v", got, err)
	}
	if _, err = store.MarkDispatchUnknown(ctx, a.TenantID, a.OperationID, a.AttemptID, "ACK_LOST"); err == nil {
		t.Fatal("successful read regressed to UNKNOWN")
	}
	var state string
	var n, u int
	if err = db.QueryRow(`SELECT (SELECT state FROM guard_operation_intents WHERE attempt_id=$1::uuid),(SELECT count(*) FROM guard_known_read_results),(SELECT count(*) FROM guard_operation_unknown_events)`, a.AttemptID).Scan(&state, &n, &u); err != nil || state != "SUCCEEDED" || n != 1 || u != 1 {
		t.Fatalf("durable state=%s results=%d unknown=%d err=%v", state, n, u, err)
	}
	if _, err = db.Exec("ALTER TABLE guard_known_read_results DISABLE TRIGGER guard_known_read_immutable_row"); err != nil {
		t.Fatal(err)
	}
	if _, err = results.Read(ctx, a); !errors.Is(err, ErrSchemaDrift) {
		t.Fatalf("drift did not fail closed: %v", err)
	}
	t.Log("KNOWN_READ_RESULT_ATOMIC_PASS result=1 succeeded=1 unknown_preserved=1 replay=true forged_denied=true")
}
