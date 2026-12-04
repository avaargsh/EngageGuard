package approval

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

// These disposable roles exercise actual SQL privileges. They are not a
// deployment grant script or proof of a human reviewer's identity.
func TestApprovalLedgerRoleConformance(t *testing.T) {
	dsn := os.Getenv("GUARD_PG_DSN")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	db := stdlib.OpenDB(*cfg)
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	suffix := time.Now().UnixNano()
	schema := fmt.Sprintf("approval_roles_%d", suffix)
	writer := fmt.Sprintf("approval_writer_%d", suffix)
	reader := fmt.Sprintf("approval_reader_%d", suffix)
	table := schema + ".guard_approval_events"
	exec := func(statement string) {
		t.Helper()
		if _, err := db.ExecContext(ctx, statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	exec("CREATE SCHEMA " + schema)
	defer func() {
		if _, err := db.ExecContext(context.Background(), "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
		for _, role := range []string{writer, reader} {
			if _, err := db.ExecContext(context.Background(), "DROP ROLE IF EXISTS "+role); err != nil {
				t.Error(err)
			}
		}
	}()
	for _, role := range []string{writer, reader} {
		exec("CREATE ROLE " + role + " NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS")
	}
	raw, err := os.ReadFile("testdata/approval_candidate.sql")
	if err != nil {
		t.Fatal(err)
	}
	exec(strings.ReplaceAll(string(raw), "__SCHEMA__", schema))
	exec("REVOKE ALL ON SCHEMA " + schema + " FROM PUBLIC")
	exec("GRANT USAGE ON SCHEMA " + schema + " TO " + writer + ", " + reader)
	exec("GRANT SELECT, INSERT ON " + table + " TO " + writer)
	exec("GRANT SELECT ON " + table + " TO " + reader)
	t.Run("role audit accepts least privilege and rejects drift", func(t *testing.T) {
		verify := func() error { return VerifyApprovalRoleSeparation(ctx, db, schema, writer, reader) }
		if err := verify(); err != nil {
			t.Fatalf("least privilege fixture: %v", err)
		}
		for _, tc := range []struct {
			name, grant, revoke string
		}{
			{"reader column insert", "GRANT INSERT (snapshot) ON " + table + " TO " + reader, "REVOKE INSERT (snapshot) ON " + table + " FROM " + reader},
			{"writer column update", "GRANT UPDATE (snapshot) ON " + table + " TO " + writer, "REVOKE UPDATE (snapshot) ON " + table + " FROM " + writer},
			{"writer loses insert", "REVOKE INSERT ON " + table + " FROM " + writer, "GRANT INSERT ON " + table + " TO " + writer},
			{"reader loses select", "REVOKE SELECT ON " + table + " FROM " + reader, "GRANT SELECT ON " + table + " TO " + reader},
			{"public insert", "GRANT INSERT ON " + table + " TO PUBLIC", "REVOKE INSERT ON " + table + " FROM PUBLIC"},
			{"public read", "GRANT SELECT ON " + table + " TO PUBLIC", "REVOKE SELECT ON " + table + " FROM PUBLIC"},
			{"public column read", "GRANT SELECT (snapshot) ON " + table + " TO PUBLIC", "REVOKE SELECT (snapshot) ON " + table + " FROM PUBLIC"},
			{"public schema usage", "GRANT USAGE ON SCHEMA " + schema + " TO PUBLIC", "REVOKE USAGE ON SCHEMA " + schema + " FROM PUBLIC"},
			{"writer schema create", "GRANT CREATE ON SCHEMA " + schema + " TO " + writer, "REVOKE CREATE ON SCHEMA " + schema + " FROM " + writer},
			{"reader inherits writer", "GRANT " + writer + " TO " + reader, "REVOKE " + writer + " FROM " + reader},
			{"writer trigger privilege", "GRANT TRIGGER ON " + table + " TO " + writer, "REVOKE TRIGGER ON " + table + " FROM " + writer},
		} {
			t.Run(tc.name, func(t *testing.T) {
				exec(tc.grant)
				defer exec(tc.revoke)
				if err := verify(); !errors.Is(err, ErrApprovalRoleUnsafe) {
					t.Fatalf("unsafe grants accepted: %v", err)
				}
			})
			if err := verify(); err != nil {
				t.Fatalf("restored privileges rejected: %v", err)
			}
		}
		if err := VerifyApprovalRoleSeparation(ctx, db, schema, writer, writer); !errors.Is(err, ErrApprovalRoleUnsafe) {
			t.Fatalf("identical roles accepted: %v", err)
		}
		if err := VerifyApprovalRoleSeparation(ctx, db, schema+"_missing", writer, reader); !errors.Is(err, ErrApprovalRoleUnsafe) {
			t.Fatalf("missing schema accepted: %v", err)
		}
	})
	var now time.Time
	if err := db.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		t.Fatal(err)
	}
	now = now.UTC()
	zero := time.Time{}.UTC()
	s := map[string]any{
		"ID":        "approval-1",
		"Binding":   map[string]string{"TenantID": "tenant-a", "OperationID": "op-1", "ActionHash": strings.Repeat("a", 64), "PolicyVersion": "policy-1"},
		"Requester": "requester", "Status": "PENDING", "Revision": 1,
		"CreatedAt": now, "ExpiresAt": now.Add(time.Minute),
		"DecisionID": "", "Reviewer": "", "DecidedAt": zero,
		"RevocationID": "", "RevokedBy": "", "RevokedAt": zero,
	}
	// Use an independent transaction for each negative case: an expected
	// permission error must not contaminate any later assertion.
	asRole := func(t *testing.T, role string, statement string, args ...any) error {
		t.Helper()
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err := tx.ExecContext(ctx, "SET LOCAL ROLE "+role); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, statement, args...); err != nil {
			return err
		}
		return tx.Commit()
	}
	denied := func(t *testing.T, role, statement string, args ...any) {
		t.Helper()
		var pgErr *pgconn.PgError
		if err := asRole(t, role, statement, args...); !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("want insufficient privilege (42501), got %v", err)
		}
	}
	insert := "INSERT INTO " + table + " (tenant_id,approval_id,operation_id,revision,snapshot) VALUES ($1,$2,$3,$4,$5::jsonb)"
	payload := func() string {
		b, err := json.Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	t.Run("trusted writer can append pending and decision", func(t *testing.T) {
		if err := asRole(t, writer, insert, "tenant-a", "approval-1", "op-1", 1, payload()); err != nil {
			t.Fatal(err)
		}
		s["Revision"], s["Status"], s["DecisionID"], s["Reviewer"], s["DecidedAt"] = 2, "APPROVED", "decision-1", "reviewer", now
		if err := asRole(t, writer, insert, "tenant-a", "approval-1", "op-1", 2, payload()); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("reader can inspect exact persisted history", func(t *testing.T) {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err := tx.ExecContext(ctx, "SET LOCAL ROLE "+reader); err != nil {
			t.Fatal(err)
		}
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM "+table+" WHERE tenant_id=$1 AND approval_id=$2", "tenant-a", "approval-1").Scan(&count); err != nil || count != 2 {
			t.Fatalf("expected two visible committed revisions, got %d: %v", count, err)
		}
	})
	t.Run("reader cannot append", func(t *testing.T) {
		denied(t, reader, insert, "tenant-a", "approval-1", "op-1", 2, payload())
	})
	for _, role := range []string{reader, writer} {
		t.Run(role+" cannot rewrite or remove history", func(t *testing.T) {
			denied(t, role, "UPDATE "+table+" SET snapshot=snapshot")
			denied(t, role, "DELETE FROM "+table)
			denied(t, role, "TRUNCATE "+table)
		})
		t.Run(role+" cannot alter trusted schema", func(t *testing.T) {
			denied(t, role, "ALTER TABLE "+table+" DISABLE TRIGGER ALL")
			denied(t, role, "DROP TABLE "+table)
			denied(t, role, "CREATE TABLE "+schema+".shadow (id int)")
		})
	}
}
