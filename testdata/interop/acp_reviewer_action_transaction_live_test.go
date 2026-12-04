// Test-only formal transaction driver installed into the pinned ACP checkout.
package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/admission"
	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestExternalGuardReviewerActionTransactionLive(t *testing.T) {
	required := func(name string) string {
		t.Helper()
		value := os.Getenv(name)
		if value == "" {
			t.Fatalf("missing live reviewer test fixture %s", name)
		}
		return value
	}
	dsn := required("PGTEST_DSN")
	certDir := required("ACP_ACTION_EVIDENCE_CERT_DIR")
	operation := required("ACP_ACTION_EVIDENCE_OPERATION")
	actionHash := required("ACP_ACTION_EVIDENCE_HASH")
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	admin, database := isolatedAuthorityRoleTestDatabase(t, ctx, dsn)
	defer admin.Close(context.Background())
	schema := "reviewer_live"
	role := fmt.Sprintf("reviewer_live_%d", time.Now().UnixNano())
	execSQL := func(q string, args ...any) {
		t.Helper()
		if _, err := admin.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	execSQL("CREATE SCHEMA " + schema)
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ConnConfig.Database = database
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	owner, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if err := runpg.Migrate(ctx, owner); err != nil {
		t.Fatal(err)
	}
	writerRole := role + "_writer"
	createLogin := func(login string) string {
		t.Helper()
		var passwordBytes [24]byte
		if _, err := rand.Read(passwordBytes[:]); err != nil {
			t.Fatal(err)
		}
		password := fmt.Sprintf("%x", passwordBytes)
		execSQL("CREATE ROLE " + login + " LOGIN PASSWORD '" + password + "'")
		return password
	}
	dropLogin := func(login string) {
		_, _ = admin.Exec(context.Background(), "DROP OWNED BY "+login)
		if _, err := admin.Exec(context.Background(), "DROP ROLE "+login); err != nil {
			t.Error(err)
		}
	}
	createLogin(role)
	defer dropLogin(role)
	writerPassword := createLogin(writerRole)
	defer dropLogin(writerRole)
	for _, login := range []string{role, writerRole} {
		execSQL("GRANT USAGE ON SCHEMA " + schema + " TO " + login)
		execSQL("GRANT SELECT ON " + schema + "." + strings.Join([]string{
			"admission_tenants", "admission_projects", "admission_principals",
			"admission_memberships", "admission_reviewer_grants",
		}, ", "+schema+".") + " TO " + login)
	}
	execSQL("GRANT INSERT ON " + schema + ".admission_reviewer_grants TO " + writerRole)
	execSQL("GRANT UPDATE(revoked_at) ON " + schema + ".admission_reviewer_grants TO " + writerRole)
	roleOID := func(login string) uint32 {
		t.Helper()
		var oid uint32
		if err := owner.QueryRow(ctx, "SELECT oid FROM pg_catalog.pg_roles WHERE rolname=$1", login).Scan(&oid); err != nil {
			t.Fatal(err)
		}
		return oid
	}
	writerOID := roleOID(writerRole)
	bindings := []runpg.ReviewerTenantPolicyBinding{
		{Login: role, RoleOID: roleOID(role), Tenant: "tenant-a"},
		{Login: writerRole, RoleOID: writerOID, Tenant: "tenant-a", Writer: true},
	}
	for _, migrate := range []func(context.Context, *pgxpool.Pool, string, []runpg.ReviewerTenantPolicyBinding) error{
		runpg.MigrateWithReviewerTenantPolicies, runpg.MigrateWithReviewerCatalogLocks,
		runpg.MigrateWithReviewerAuditLedger, runpg.MigrateWithReviewerAuditWriter,
	} {
		if err := migrate(ctx, owner, schema, bindings); err != nil {
			t.Fatal(err)
		}
	}
	if err := runpg.MigrateWithReviewerAuditWriter(ctx, owner, schema, bindings); err != nil {
		t.Fatalf("re-attest v20 fixture: %v", err)
	}
	pin, err := reviewerAuditRuntimeFingerprint(ctx, owner, schema)
	if err != nil {
		t.Fatal(err)
	}
	writerConfig := cfg.Copy()
	writerConfig.ConnConfig.User, writerConfig.ConnConfig.Password = writerRole, writerPassword
	writer, err := pgxpool.NewWithConfig(ctx, writerConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	for _, stmt := range []string{
		"INSERT INTO reviewer_live.admission_tenants VALUES ('tenant-a',true)",
		"INSERT INTO reviewer_live.admission_projects VALUES ('tenant-a','project-1',true,'policy-1')",
		"INSERT INTO reviewer_live.admission_principals VALUES ('tenant-a','https://id.example','alice','principal-1','reviewer-1',true)",
		"INSERT INTO reviewer_live.admission_memberships VALUES ('tenant-a','project-1','principal-1','client-1','RUNNER',true)",
		"INSERT INTO reviewer_live.admission_principals VALUES ('tenant-a','https://id.example','formal-issuer','formal-issuer','formal-issuer',true)",
		"INSERT INTO reviewer_live.admission_memberships VALUES ('tenant-a','project-1','formal-issuer','formal-client','RUNNER',true)",
	} {
		execSQL(stmt)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	const bearer = "formal-fixture-token"
	idp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, secret, ok := r.BasicAuth()
		if r.Method != http.MethodPost || r.URL.Path != "/introspect" || !ok ||
			id != "acp-fixture" || secret != "fixture-only" || r.ParseForm() != nil ||
			r.PostForm.Get("token_type_hint") != "access_token" {
			http.Error(w, "invalid fixture request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.PostForm.Get("token") != bearer {
			_, _ = fmt.Fprint(w, `{"active":false}`)
			return
		}
		_, _ = fmt.Fprintf(w, `{"active":true,"iss":"https://id.example","aud":"acp-control-plane","sub":"formal-issuer","client_id":"formal-client","scope":%q,"token_type":"Bearer","exp":%d}`,
			admission.ReviewerGrantManageScope, now.Add(10*time.Minute).Unix())
	}))
	defer idp.Close()
	auth, err := admission.NewIntrospector(admission.IntrospectionConfig{
		Endpoint: idp.URL + "/introspect", Issuer: "https://id.example", Audience: "acp-control-plane",
		ClientID: "acp-fixture", ClientSecret: "fixture-only", HTTPClient: idp.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	issue := admission.ReviewerGrantIntent{
		TenantID: "tenant-a", ProjectID: "project-1", PrincipalID: "principal-1", ClientID: "client-1",
		OperationID: operation, ActionHash: actionHash,
		Permission: "approval.decide", PolicyRevision: "policy-1", Command: "issue", ExpiresAt: now.Add(5 * time.Minute),
	}
	revoke := issue
	revoke.Command, revoke.ExpiresAt = "revoke", time.Time{}
	bad := issue
	bad.ActionHash = strings.Repeat("0", 64)
	entries := []admission.ReviewerIssuerEntry{
		{Issuer: "https://id.example", Subject: "formal-issuer", ClientID: "formal-client", PrincipalID: "formal-issuer", Intent: issue},
		{Issuer: "https://id.example", Subject: "formal-issuer", ClientID: "formal-client", PrincipalID: "formal-issuer", Intent: revoke},
		{Issuer: "https://id.example", Subject: "formal-issuer", ClientID: "formal-client", PrincipalID: "formal-issuer", Intent: bad},
	}
	newPolicy := func(pool *pgxpool.Pool) *admission.ReviewerIssuerPolicy {
		t.Helper()
		policy, err := admission.NewReviewerIssuerPolicy(auth, runpg.New(pool), now.Add(20*time.Minute), entries)
		if err != nil {
			t.Fatal(err)
		}
		return policy
	}
	policy := newPolicy(writer)
	cert, err := tls.LoadX509KeyPair(filepath.Join(certDir, "client.crt"), filepath.Join(certDir, "client.key"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	pem, err := os.ReadFile(filepath.Join(certDir, "ca.crt"))
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		t.Fatal("missing disposable CA")
	}
	client, err := admission.NewGuardReviewerActionEvidenceClient(required("ACP_ACTION_EVIDENCE_ORIGIN"),
		"spiffe://reviewer.test/ns/guard/sa/engageguard", "spiffe://reviewer.test/ns/acp/sa/authority", issue.TenantID, roots, cert)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	authority := client.ResolveReviewerActionEvidence
	const issueID = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
	const revokeID = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
	lostACK := errors.New("simulated lost COMMIT acknowledgement")
	apply := func(token string, q admission.ReviewerGrantIntent, request string, commit, loseACK bool) (reviewerFormalGrantReceipt, error) {
		tx, err := writer.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
		if err != nil {
			return reviewerFormalGrantReceipt{}, err
		}
		defer tx.Rollback(context.Background())
		receipt, err := applyReviewerFormalGrantTransaction(ctx, tx, schema, writerRole, writerOID, pin, policy, token, request, q, authority)
		if err != nil || !commit {
			return receipt, err
		}
		if err := tx.Commit(ctx); err != nil {
			return reviewerFormalGrantReceipt{}, err
		}
		if loseACK {
			return reviewerFormalGrantReceipt{}, lostACK
		}
		return receipt, nil
	}
	counts := func(grants, audits int) {
		t.Helper()
		var g, a int
		if err := owner.QueryRow(ctx, "SELECT (SELECT count(*) FROM admission_reviewer_grants),(SELECT count(*) FROM reviewer_grant_audit)").Scan(&g, &a); err != nil || g != grants || a != audits {
			t.Fatalf("grant/audit counts %d/%d want %d/%d: %v", g, a, grants, audits, err)
		}
	}
	if _, err := apply(bearer, bad, issueID, true, false); !errors.Is(err, admission.ErrPolicyDenied) {
		t.Fatalf("Guard hash rejection did not propagate: %v", err)
	}
	counts(0, 0)
	if _, err := apply("inactive-token", issue, issueID, true, false); !errors.Is(err, admission.ErrUnauthenticated) {
		t.Fatalf("inactive issuer not rejected: %v", err)
	}
	counts(0, 0)
	if r, err := apply(bearer, issue, issueID, false, false); err != nil || !r.Changed || r.Historical {
		t.Fatalf("transaction-local issue: %+v %v", r, err)
	}
	counts(0, 0)
	t.Log("ACP_REMOTE_EVIDENCE_ROLLBACK_PASS grants=0 audits=0")
	if _, err := apply(bearer, issue, issueID, true, true); !errors.Is(err, lostACK) {
		t.Fatalf("expected simulated lost COMMIT acknowledgement: %v", err)
	}
	counts(1, 1)
	// Reconnect with a new pool, fresh authenticated preflight and the stable
	// request ID. Recover only the durable receipt, not current permission.
	recovery, err := pgxpool.NewWithConfig(ctx, writerConfig.Copy())
	if err != nil {
		t.Fatal(err)
	}
	defer recovery.Close()
	recoveryTx, err := recovery.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.Serializable})
	if err != nil {
		t.Fatal(err)
	}
	defer recoveryTx.Rollback(context.Background())
	proof, err := newPolicy(recovery).PreflightEvidenceInTransaction(ctx, recoveryTx, schema, bearer, issueID, issue, authority)
	if err != nil {
		t.Fatal(err)
	}
	first, err := recoverReviewerGrantCommit(ctx, recoveryTx, schema, proof, issueID, issue)
	if err != nil || !first.Historical || !first.Changed || !reviewerMutationDigest.MatchString(first.AuthorityDigest) {
		t.Fatalf("recover durable issue: %+v %v", first, err)
	}
	if err := recoveryTx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	retry, err := apply(bearer, issue, issueID, true, false)
	if err != nil || retry != first {
		t.Fatalf("issue replay changed receipt: %+v %v", retry, err)
	}
	counts(1, 1)
	t.Log("ACP_REMOTE_EVIDENCE_RECOVERY_PASS grants=1 audits=1")
	terminal, err := apply(bearer, revoke, revokeID, true, false)
	if err != nil || !terminal.Changed || terminal.RevokedAt.IsZero() {
		t.Fatalf("formal revoke: %+v %v", terminal, err)
	}
	counts(1, 2)
	retry, err = apply(bearer, revoke, revokeID, true, false)
	if err != nil || !retry.Historical || !retry.RevokedAt.Equal(terminal.RevokedAt) {
		t.Fatalf("formal revoke replay: %+v %v", retry, err)
	}
	retry, err = apply(bearer, issue, issueID, true, false)
	if err != nil || retry != first {
		t.Fatalf("historical issue after revoke changed receipt: %+v %v", retry, err)
	}
	counts(1, 2)
	var revoked bool
	if err := owner.QueryRow(ctx, "SELECT revoked_at IS NOT NULL FROM admission_reviewer_grants WHERE operation_id=$1::uuid", operation).Scan(&revoked); err != nil || !revoked {
		t.Fatalf("historical receipt resurrected grant: %v", err)
	}
	t.Log("ACP_REMOTE_EVIDENCE_TRANSACTION_PASS grants=1 audits=2 revoked=true hash_denied=true production=false")
}
