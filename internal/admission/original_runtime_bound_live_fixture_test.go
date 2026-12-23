package admission

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/avaargsh/EngageGuard/internal/acceptance/postgres"
)

// This fixture provisions a new database rather than changing PUBLIC TEMP
// on guard_ci, since Go can run admission and postgres packages concurrently.
// The candidate DDL is read from the checked-out source, not registered by
// Migrate. No historical identity backfill or production bootstrap is used.
func isolatedBoundAdmissionPostgres(t *testing.T) (string, string, string, *sql.DB, *sql.DB, *sql.DB) {
	t.Helper()
	schema, writerRole, readerRole, admin, writer, reader, _ := isolatedBoundAdmissionPostgresWithConfig(t)
	return schema, writerRole, readerRole, admin, writer, reader
}

func isolatedBoundAdmissionPostgresWithConfig(t *testing.T) (string, string, string, *sql.DB, *sql.DB, *sql.DB, *pgx.ConnConfig) {
	t.Helper()
	schema, writerRole, readerRole, admin, writer, reader, writerConfig, _ := isolatedBoundAdmissionPostgresWithConfigs(t)
	return schema, writerRole, readerRole, admin, writer, reader, writerConfig
}

func isolatedBoundAdmissionPostgresWithConfigs(t *testing.T) (string, string, string, *sql.DB, *sql.DB, *sql.DB, *pgx.ConnConfig, *pgx.ConnConfig) {
	t.Helper()
	dsn := os.Getenv("GUARD_PG_DSN")
	if dsn == "" {
		t.Skip("GUARD_PG_DSN required for live bound admission")
	}
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	if config.Database != "guard_ci" {
		t.Skip("live bound admission requires disposable guard_ci bootstrap database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	bootstrap := stdlib.OpenDB(*config)
	t.Cleanup(func() { _ = bootstrap.Close() })
	var actual string
	if err := bootstrap.QueryRowContext(ctx, "SELECT pg_catalog.current_database()").Scan(&actual); err != nil || actual != "guard_ci" {
		t.Fatalf("unexpected bootstrap database: %q %v", actual, err)
	}
	suffix := fmt.Sprintf("%d", time.Now().UnixNano())
	database := "guard_bound_ci_" + suffix
	schema := "guard_bound"
	writerRole := "guard_bound_writer_" + suffix
	readerRole := "guard_bound_reader_" + suffix
	if _, err := bootstrap.ExecContext(ctx, "CREATE DATABASE "+database+" TEMPLATE template0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanupCtx, stop := context.WithTimeout(context.Background(), 15*time.Second)
		defer stop()
		if _, err := bootstrap.ExecContext(cleanupCtx, "DROP DATABASE "+database+" WITH (FORCE)"); err != nil {
			t.Errorf("drop isolated database: %v", err)
		}
		for _, role := range []string{writerRole, readerRole} {
			if _, err := bootstrap.ExecContext(cleanupCtx, "DROP ROLE IF EXISTS "+role); err != nil {
				t.Errorf("drop isolated role %s: %v", role, err)
			}
		}
	})
	adminConfig := config.Copy()
	adminConfig.Database = database
	adminConfig.RuntimeParams["search_path"] = schema
	admin := stdlib.OpenDB(*adminConfig)
	t.Cleanup(func() { _ = admin.Close() })
	exec := func(statement string) {
		t.Helper()
		if _, err := admin.ExecContext(ctx, statement); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE SCHEMA " + schema)
	exec("REVOKE TEMPORARY ON DATABASE " + database + " FROM PUBLIC")
	if err := postgres.Migrate(ctx, admin); err != nil {
		t.Fatal(err)
	}
	ddl, err := os.ReadFile("../acceptance/postgres/schema_original_runtime_identity_v20.sql")
	if err != nil {
		t.Fatal(err)
	}
	tx, err := admin.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	for _, stmt := range strings.Split(string(ddl), "\n-- statement break\n") {
		if strings.TrimSpace(stmt) != "" {
			if _, err := tx.ExecContext(ctx, stmt); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	var writerConfig, readerConfig *pgx.ConnConfig
	login := func(role string) *sql.DB {
		t.Helper()
		random := make([]byte, 24)
		if _, err := rand.Read(random); err != nil {
			t.Fatal(err)
		}
		password := fmt.Sprintf("%x", random)
		exec("CREATE ROLE " + role + " LOGIN PASSWORD '" + password + "'")
		exec("GRANT USAGE ON SCHEMA " + schema + " TO " + role)
		roleConfig := adminConfig.Copy()
		roleConfig.User, roleConfig.Password = role, password
		if role == writerRole {
			writerConfig = roleConfig.Copy()
		} else {
			readerConfig = roleConfig.Copy()
		}
		pool := stdlib.OpenDB(*roleConfig)
		t.Cleanup(func() { _ = pool.Close() })
		var session, current, actualDB string
		if err := pool.QueryRowContext(ctx, "SELECT session_user,current_user,current_database()").Scan(&session, &current, &actualDB); err != nil || session != role || current != role || actualDB != database {
			t.Fatalf("independent isolated login: %q %q %q %v", session, current, actualDB, err)
		}
		return pool
	}
	writer, reader := login(writerRole), login(readerRole)
	for _, table := range []string{"guard_action_operations", "guard_accepted_submission_snapshots", "guard_original_runtime_identities"} {
		exec("GRANT SELECT, INSERT ON " + table + " TO " + writerRole)
		exec("GRANT SELECT ON " + table + " TO " + readerRole)
	}
	exec("GRANT SELECT ON guard_schema_migrations TO " + writerRole)
	exec("GRANT INSERT ON guard_outbox_events TO " + writerRole)
	return schema, writerRole, readerRole, admin, writer, reader, writerConfig, readerConfig
}

func TestIsolatedBoundAdmissionPostgresFixture(t *testing.T) {
	schema, writerRole, readerRole, admin, writer, reader := isolatedBoundAdmissionPostgres(t)
	ctx := context.Background()
	var versions int
	if err := admin.QueryRowContext(ctx, "SELECT count(*) FROM guard_schema_migrations WHERE version>=20").Scan(&versions); err != nil || versions != 0 {
		t.Fatalf("candidate registered unexpectedly: %d %v", versions, err)
	}
	for _, pool := range []*sql.DB{writer, reader} {
		var temp bool
		if err := pool.QueryRowContext(ctx, "SELECT pg_catalog.has_database_privilege(current_user,current_database(),'TEMPORARY')").Scan(&temp); err != nil || temp {
			t.Fatalf("unexpected TEMP: %v %v", temp, err)
		}
	}
	if _, err := postgres.NewOriginalIdentityCandidateWriter(writer, schema, writerRole, readerRole); err != nil {
		t.Fatal(err)
	}
	t.Log("GUARD_BOUND_ADMISSION_ISOLATED_FIXTURE_PASS separate_database=true independent_login=true temp=denied registered=false production=false")
}

// The explicit result profile must not change the original restricted
// admission adapter or same-key replay. This uses real independent logins.
func TestKnownReadProfilePreservesBoundAdmission(t *testing.T) {
	schema, writerRole, readerRole, admin, writer, reader := isolatedBoundAdmissionPostgres(t)
	ctx := context.Background()
	if _, err := postgres.InstallKnownReadResultCandidate(ctx, admin, schema); err != nil {
		t.Fatal(err)
	}
	w, err := postgres.NewOriginalIdentityCandidateWriter(writer, schema, writerRole, readerRole)
	if err != nil {
		t.Fatal(err)
	}
	r, err := postgres.NewOriginalIdentityCandidateReader(reader, schema, writerRole, readerRole)
	if err != nil {
		t.Fatal(err)
	}
	id := postgres.OriginalRuntimeIdentity{SchemaVersion: "guard.original-runtime-identity.v1", TenantID: "tenant-wire", SubjectID: "subject-wire", ActorID: "actor-wire", WorkloadID: "workload-wire", ServiceID: "agent-runtime", SPIFFEID: runtimeSPIFFE, TrustRootSHA256: strings.Repeat("a", 64)}
	raw := []byte(goodBody())
	// Reproduce the actual 503 reported by the composed driver: granting
	// a third result role direct SELECT on original identity violates the
	// existing exact writer/reader allowlist. The result FK enforces identity
	// existence without granting direct access to that private ledger.
	probe := fmt.Sprintf("guard_result_probe_%d", time.Now().UnixNano())
	if _, err := admin.ExecContext(ctx, "CREATE ROLE "+probe+" NOLOGIN"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = admin.Exec("DROP OWNED BY " + probe); _, _ = admin.Exec("DROP ROLE " + probe) })
	if _, err := admin.ExecContext(ctx, "GRANT SELECT ON guard_original_runtime_identities TO "+probe); err != nil {
		t.Fatal(err)
	}
	if _, _, err := w.AcceptOriginalIdentity(ctx, id, "bound-known-profile", raw); !errors.Is(err, postgres.ErrOriginalIdentityRoleUnsafe) {
		t.Fatalf("third identity reader did not reproduce admission refusal: %v", err)
	}
	if _, err := admin.ExecContext(ctx, "REVOKE SELECT ON guard_original_runtime_identities FROM "+probe); err != nil {
		t.Fatal(err)
	}
	first, created, err := w.AcceptOriginalIdentity(ctx, id, "bound-known-profile", raw)
	if err != nil || !created {
		t.Fatalf("first admitted: %v %v", created, err)
	}
	second, created, err := w.AcceptOriginalIdentity(ctx, id, "bound-known-profile", raw)
	if err != nil || created || second != first {
		t.Fatalf("exact replay: %v %v", created, err)
	}
	got, identity, err := r.ReadOriginalIdentity(ctx, id.TenantID, first.OperationID)
	if err != nil || identity != id || string(got.Raw) != string(raw) {
		t.Fatalf("independent read %v", err)
	}
}
