// Test-only driver installed in a disposable, pinned ACP checkout by CI.
// It uses the existing ACP handler, migration, and exact role guards; it is
// not a deployable server or a grant issuance path.
package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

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
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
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
	var passwordBytes [24]byte
	if _, err := rand.Read(passwordBytes[:]); err != nil {
		t.Fatal(err)
	}
	password := fmt.Sprintf("%x", passwordBytes)
	execSQL("CREATE ROLE " + role + " LOGIN PASSWORD '" + password + "'")
	defer func() {
		_, _ = admin.Exec(context.Background(), "DROP OWNED BY "+role)
		if _, err := admin.Exec(context.Background(), "DROP ROLE "+role); err != nil {
			t.Error(err)
		}
	}()
	execSQL("GRANT USAGE ON SCHEMA " + schema + " TO " + role)
	execSQL("GRANT SELECT ON " + schema + "." + strings.Join([]string{
		"admission_tenants", "admission_projects", "admission_principals",
		"admission_memberships", "admission_reviewer_grants",
	}, ", "+schema+".") + " TO " + role)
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
	} {
		execSQL(stmt)
	}
	verify := func(phase string) {
		t.Helper()
		cmd := exec.CommandContext(ctx, binary, "-test.v", "-test.run", "^TestExternalLiveACPReviewerClient$")
		cmd.Env = []string{
			"GUARD_LIVE_REVIEWER=1", "GUARD_REVIEWER_PHASE=" + phase,
			"GUARD_REVIEWER_ORIGIN=" + server.URL,
			"GUARD_REVIEWER_CERT=" + filepath.Join(certDir, "client.crt"),
			"GUARD_REVIEWER_KEY=" + filepath.Join(certDir, "client.key"),
			"GUARD_REVIEWER_ROOTS=" + filepath.Join(certDir, "ca.crt"),
		}
		output, err := cmd.CombinedOutput()
		t.Logf("%s", output)
		if err != nil || !strings.Contains(string(output), "GUARD_LIVE_REVIEWER_PASS phase="+phase) ||
			!strings.Contains(string(output), "--- PASS: TestExternalLiveACPReviewerClient") {
			t.Fatalf("external Guard phase %s failed or skipped: %v", phase, err)
		}
	}
	verify("absent")
	execSQL("INSERT INTO reviewer_live.admission_reviewer_grants VALUES ('tenant-a','project-1','principal-1','client-1',$1::uuid,$2,'approval.decide','policy-1',clock_timestamp()+interval '5 minutes',NULL)",
		"11111111-1111-4111-8111-111111111111", strings.Repeat("a", 64))
	verify("active")
	execSQL("GRANT UPDATE(revoked_at) ON reviewer_live.admission_reviewer_grants TO " + role)
	verify("acl_drift")
	execSQL("REVOKE UPDATE(revoked_at) ON reviewer_live.admission_reviewer_grants FROM " + role)
	verify("restored")
	// Revocation is committed by the test owner, not the read-only peer.
	execSQL("UPDATE reviewer_live.admission_reviewer_grants SET revoked_at=clock_timestamp()")
	verify("revoked")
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
	t.Log("ACP_GUARD_REVIEWER_INTEROP_PASS terminal_grants=1 production=false")
}
