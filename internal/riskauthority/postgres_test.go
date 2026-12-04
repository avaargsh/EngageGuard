package riskauthority

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestPostgresRiskAuthorityDecisionAndRevocationAreDurableAndAppendOnly(t *testing.T) {
	dsn := os.Getenv("GUARD_PG_DSN")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	schema := fmt.Sprintf("risk_authority_%d", time.Now().UnixNano())
	store, err := NewPostgres(db, schema)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.VerifySchema(ctx); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := db.ExecContext(context.Background(), "DROP SCHEMA \""+schema+"\" CASCADE"); err != nil {
			t.Error(err)
		}
	}()

	manifest := PolicyManifest{
		SchemaVersion: PolicySchemaV1, TenantID: testTenant, PolicyVersion: testPolicyVersion,
		PolicyDigest: strings.Repeat("a", 64), EvaluatorSPIFFE: testEvaluatorSPIFFE,
		EvaluatorPublicKey: "cHVibGljLWtleQ==", PolicyDocument: []byte("signed policy document"),
		NotBefore: testNow().Add(-time.Minute), ExpiresAt: testNow().Add(time.Hour),
	}
	if err := store.PutPolicy(ctx, manifest, "c2lnbmF0dXJl", testAdminSPIFFE); err != nil {
		t.Fatal(err)
	}
	record, err := store.GetPolicy(ctx, testTenant, testPolicyVersion)
	if err != nil || record.Manifest.PolicyDigest != manifest.PolicyDigest {
		t.Fatalf("policy read=%+v err=%v", record, err)
	}
	decision := Decision{
		DecisionID: "11111111-1111-4111-8111-111111111111",
		Binding:    ReviewBinding{TenantID: testTenant, OperationID: testOperation, ActionHash: testActionHash, PolicyVersion: testPolicyVersion},
		Revision:   testRevision, PolicyDigest: manifest.PolicyDigest, EvidenceDigest: strings.Repeat("b", 64),
		RevocationEpoch: 1, Status: StatusAllow, IssuedAt: testNow().Add(-time.Second),
		ExpiresAt: testNow().Add(time.Minute), EvaluatorSPIFFE: testEvaluatorSPIFFE,
		AssertionSignature: "c2lnbmF0dXJl",
	}
	if got, err := store.PutDecision(ctx, decision); err != nil || got.DecisionID != decision.DecisionID {
		t.Fatalf("put decision=%+v err=%v", got, err)
	}
	got, err := store.ReadDecision(ctx, decision.Binding, decision.Revision)
	if err != nil || got.Status != StatusAllow || got.Revoked {
		t.Fatalf("read decision=%+v err=%v", got, err)
	}
	revoked, err := store.Revoke(ctx, testTenant, decision.DecisionID, decision.Revision, testRevokerSPIFFE, strings.Repeat("c", 64), testNow())
	if err != nil || !revoked.Revoked || revoked.RevocationEpoch != 2 {
		t.Fatalf("revoke=%+v err=%v", revoked, err)
	}
	got, err = store.ReadDecision(ctx, decision.Binding, decision.Revision)
	if err != nil || !got.Revoked || got.RevocationEpoch != 2 {
		t.Fatalf("post-restart read=%+v err=%v", got, err)
	}
	if _, err := db.ExecContext(ctx, "UPDATE \""+schema+"\".risk_decisions SET status='DENY' WHERE decision_id=$1", decision.DecisionID); err == nil {
		t.Fatal("risk decision UPDATE bypassed append-only trigger")
	}
	if _, err := db.ExecContext(ctx, "DELETE FROM \""+schema+"\".risk_decisions WHERE decision_id=$1", decision.DecisionID); err == nil {
		t.Fatal("risk decision DELETE bypassed append-only trigger")
	}
	if _, err := store.ReadDecision(ctx, ReviewBinding{TenantID: "tenant-b", OperationID: testOperation, ActionHash: testActionHash, PolicyVersion: testPolicyVersion}, decision.Revision); err == nil {
		t.Fatal("cross-tenant read returned decision")
	}
}
