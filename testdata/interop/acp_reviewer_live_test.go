// Test-only driver installed in a disposable, pinned ACP checkout by CI.
// It exercises the existing unmounted ACP reader and formal grant transaction
// against disposable v20 storage; it is not a deployable issuer or server.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/agent-control-panel/internal/admission"
	"github.com/avaargsh/agent-control-panel/internal/authorityhttp"
	runpg "github.com/avaargsh/agent-control-panel/internal/runintent/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestExternalGuardReviewerPermissionLive(t *testing.T) {
	required := func(name string) string {
		t.Helper()
		value := os.Getenv(name)
		if value == "" {
			t.Fatalf("missing live reviewer test fixture %s", name)
		}
		return value
	}
	dsn := required("PGTEST_DSN")
	binary := required("GUARD_REVIEWER_TEST_BIN")
	certDir := required("GUARD_REVIEWER_CERT_DIR")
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
	password := createLogin(role)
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
	readerConfig := cfg.Copy()
	readerConfig.ConnConfig.User = role
	readerConfig.ConnConfig.Password = password
	readerPool, err := pgxpool.NewWithConfig(ctx, readerConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer readerPool.Close()
	bound, err := authorityhttp.NewPostgresReviewerReader(readerPool, schema, func(ctx context.Context, tx pgx.Tx) error {
		return verifyReviewerRoleOnConnection(ctx, tx, schema, role)
	})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := authorityhttp.NewGuardReviewerPermissionHandler(bound,
		"spiffe://reviewer.test/ns/guard/sa/engageguard", "tenant-a", func(ctx context.Context) error {
			return verifyReviewerDatabaseRole(ctx, readerPool, schema, role)
		})
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(certDir, "server.crt"), filepath.Join(certDir, "server.key"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	pem, err := os.ReadFile(filepath.Join(certDir, "ca.crt"))
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		t.Fatal("missing disposable CA")
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: roots, Certificates: []tls.Certificate{cert},
	}
	server.StartTLS()
	defer server.Close()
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
	// Keep one child/client and one Guard approval service alive throughout.
	// It creates a durable accepted operation and computes the normative hash
	// using actual Guard code. Only the test policy adopts that fixture binding.
	cmd := exec.CommandContext(ctx, binary, "-test.v", "-test.run", "^TestExternalLiveACPReviewerClient$")
	cmd.Env = []string{
		"GUARD_LIVE_REVIEWER=1", "GUARD_REVIEWER_ORIGIN=" + server.URL,
		"GUARD_REVIEWER_CERT_DIR=" + certDir, "GUARD_REVIEWER_DSN=" + dsn,
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = cmd.Stdout
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waited := false
	defer func() {
		if !waited {
			_ = stdin.Close()
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	scan := bufio.NewScanner(stdout)
	scan.Buffer(make([]byte, 4096), 1<<20)
	readMarker := func(prefix string) string {
		t.Helper()
		for scan.Scan() {
			line := scan.Text()
			t.Log(line)
			if strings.HasPrefix(line, prefix) {
				return line
			}
		}
		t.Fatalf("Guard process exited before %s: %v", prefix, scan.Err())
		return ""
	}
	fields := strings.Fields(readMarker("GUARD_LIVE_REVIEWER_READY "))
	if len(fields) != 4 || !reviewerMutationUUID.MatchString(fields[1]) || !reviewerMutationDigest.MatchString(fields[2]) {
		t.Fatal("invalid Guard operation/action digest")
	}
	operation, actionHash := fields[1], fields[2]
	verify := func(phase string) {
		t.Helper()
		if _, err := fmt.Fprintln(stdin, phase); err != nil {
			t.Fatal(err)
		}
		if got := readMarker("GUARD_LIVE_REVIEWER_PASS "); got != "GUARD_LIVE_REVIEWER_PASS phase="+phase {
			t.Fatalf("unexpected Guard phase: %s", got)
		}
	}
	// The disposable HTTPS IdP and Guard ActionRequest resolver are fixtures.
	// The action evidence receipt comes from the same Guard process and
	// accepted operation as the approval ledger below.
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
	entries := []admission.ReviewerIssuerEntry{
		{Issuer: "https://id.example", Subject: "formal-issuer", ClientID: "formal-client", PrincipalID: "formal-issuer", Intent: issue},
		{Issuer: "https://id.example", Subject: "formal-issuer", ClientID: "formal-client", PrincipalID: "formal-issuer", Intent: revoke},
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
	evidenceCert, err := tls.LoadX509KeyPair(filepath.Join(certDir, "evidence-client.crt"), filepath.Join(certDir, "evidence-client.key"))
	if err != nil {
		t.Fatal(err)
	}
	evidenceClient, err := admission.NewGuardReviewerActionEvidenceClient(fields[3],
		"spiffe://reviewer.test/ns/guard/sa/engageguard", "spiffe://reviewer.test/ns/acp/sa/authority", issue.TenantID, roots, evidenceCert)
	if err != nil {
		t.Fatal(err)
	}
	defer evidenceClient.CloseIdleConnections()
	authority := evidenceClient.ResolveReviewerActionEvidence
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
	verify("absent")
	if _, err := apply("inactive-token", issue, issueID, true, false); !errors.Is(err, admission.ErrUnauthenticated) {
		t.Fatalf("inactive issuer not rejected: %v", err)
	}
	counts(0, 0)
	if r, err := apply(bearer, issue, issueID, false, false); err != nil || !r.Changed || r.Historical {
		t.Fatalf("transaction-local issue: %+v %v", r, err)
	}
	counts(0, 0)
	verify("absent")
	t.Log("ACP_FORMAL_REVIEWER_ROLLBACK_PASS grants=0 audits=0")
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
	t.Log("ACP_FORMAL_REVIEWER_RECOVERY_PASS grants=1 audits=1")
	verify("active")
	execSQL("GRANT UPDATE(revoked_at) ON reviewer_live.admission_reviewer_grants TO " + role)
	verify("acl_drift")
	execSQL("REVOKE UPDATE(revoked_at) ON reviewer_live.admission_reviewer_grants FROM " + role)
	verify("restored")
	terminal, err := apply(bearer, revoke, revokeID, true, false)
	if err != nil || !terminal.Changed || terminal.Historical || terminal.RevokedAt.IsZero() {
		t.Fatalf("formal revoke: %+v %v", terminal, err)
	}
	counts(1, 2)
	verify("revoked")
	retry, err = apply(bearer, revoke, revokeID, true, false)
	if err != nil || !retry.Historical || retry.Changed != terminal.Changed ||
		retry.RequestDigest != terminal.RequestDigest || retry.AuthorityDigest != terminal.AuthorityDigest ||
		!retry.RevokedAt.Equal(terminal.RevokedAt) {
		t.Fatalf("revoke replay changed receipt: %+v %v", retry, err)
	}
	retry, err = apply(bearer, issue, issueID, true, false)
	if err != nil || retry != first {
		t.Fatalf("historical issue after revoke: %+v %v", retry, err)
	}
	counts(1, 2)
	verify("revoked")
	var exactAudits int
	if err := owner.QueryRow(ctx, "SELECT count(*) FROM reviewer_grant_audit WHERE issuer_principal='formal-issuer' AND changed AND ((request_id=$1::uuid AND command='issue' AND request_digest=$2 AND authority_digest=$3 AND revoked_at IS NULL) OR (request_id=$4::uuid AND command='revoke' AND request_digest=$5 AND authority_digest=$6 AND revoked_at=$7))",
		issueID, first.RequestDigest, first.AuthorityDigest, revokeID, terminal.RequestDigest, terminal.AuthorityDigest, terminal.RevokedAt).Scan(&exactAudits); err != nil || exactAudits != 2 {
		t.Fatalf("exact durable audit receipts: %d %v", exactAudits, err)
	}
	var count int
	var revoked bool
	if err := admin.QueryRow(ctx, "SELECT count(*), bool_and(revoked_at IS NOT NULL) FROM reviewer_live.admission_reviewer_grants").Scan(&count, &revoked); err != nil || count != 1 || !revoked {
		t.Fatalf("terminal grant evidence: count=%d revoked=%v err=%v", count, revoked, err)
	}
	_, err = admin.Exec(ctx, "UPDATE reviewer_live.admission_reviewer_grants SET revoked_at=NULL")
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
		t.Fatalf("terminal grant resurrection not denied: %v", err)
	}
	verify("revoked")
	if err := stdin.Close(); err != nil {
		t.Fatal(err)
	}
	var ledgerPass, testPass bool
	for scan.Scan() {
		line := scan.Text()
		t.Log(line)
		ledgerPass = ledgerPass || strings.Contains(line, "GUARD_LIVE_APPROVAL_LEDGER_PASS operations=1 events=2 permits=0 execution_audit=0 persistent_client=true")
		testPass = testPass || strings.Contains(line, "--- PASS: TestExternalLiveACPReviewerClient")
	}
	err = cmd.Wait()
	waited = true
	if err != nil || scan.Err() != nil || !ledgerPass || !testPass {
		t.Fatalf("persistent Guard approval process failed or skipped: %v scanner=%v", err, scan.Err())
	}
	t.Log("ACP_GUARD_SAME_OPERATION_REMOTE_EVIDENCE_PASS grant=committed approval=observed revoked=denied resolver=fixture production=false")
	t.Log("ACP_GUARD_REVIEWER_INTEROP_PASS terminal_grants=1 audits=2 production=false")
}
