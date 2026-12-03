package approval

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// Hosted Go CI supplies GUARD_PG_DSN. Run on a disposable database only.
func TestApprovalSchemaConformance(t *testing.T) {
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
	schema := fmt.Sprintf("approval_gate_%d", time.Now().UnixNano())
	q := "\"" + schema + "\""
	if _, err = db.ExecContext(ctx, "CREATE SCHEMA "+q); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := db.ExecContext(context.Background(), "DROP SCHEMA "+q+" CASCADE"); err != nil {
			t.Error(err)
		}
	}()
	raw, err := os.ReadFile("testdata/approval_candidate.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, strings.ReplaceAll(string(raw), "__SCHEMA__", q)); err != nil {
		t.Fatal(err)
	}
	table := q + ".guard_approval_events"
	other := stdlib.OpenDB(*cfg)
	defer other.Close()
	var now time.Time
	if err = db.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		t.Fatal(err)
	}
	now = now.UTC()
	zero := time.Time{}.UTC()
	snapshot := func(id, op string, rev int, status string) map[string]any {
		return map[string]any{
			"ID": id, "Binding": map[string]string{"TenantID": "tenant-a", "OperationID": op, "ActionHash": strings.Repeat("a", 64), "PolicyVersion": "policy-1"},
			"Requester": "requester", "Status": status, "Revision": rev,
			"CreatedAt": now, "ExpiresAt": now.Add(time.Minute),
			"DecisionID": "", "Reviewer": "", "DecidedAt": zero,
			"RevocationID": "", "RevokedBy": "", "RevokedAt": zero,
		}
	}
	approved := func(id, op string) map[string]any {
		s := snapshot(id, op, 2, "APPROVED")
		s["DecisionID"], s["Reviewer"], s["DecidedAt"] = "decision", "reviewer", now
		return s
	}
	insert := func(db *sql.DB, s map[string]any) error {
		raw, err := json.Marshal(s)
		if err != nil {
			return err
		}
		b := s["Binding"].(map[string]string)
		_, err = db.ExecContext(ctx, "INSERT INTO "+table+" (tenant_id,approval_id,operation_id,revision,snapshot) VALUES ($1,$2,$3,$4,$5::jsonb)", b["TenantID"], s["ID"], b["OperationID"], s["Revision"], string(raw))
		return err
	}
	mustInsert := func(s map[string]any) {
		t.Helper()
		if err := insert(db, s); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("reject forged initial approval", func(t *testing.T) {
		s := approved("forged", "op-forged")
		s["Revision"] = 1
		if err := insert(db, s); err == nil {
			t.Fatal("forged approved revision one accepted")
		}
	})
	t.Run("reject orphan revision", func(t *testing.T) {
		if err := insert(db, approved("orphan", "op-orphan")); err == nil {
			t.Fatal("orphan revision accepted")
		}
	})
	mustInsert(snapshot("valid", "op-valid", 1, "PENDING"))
	t.Run("reject immutable binding drift", func(t *testing.T) {
		s := approved("valid", "op-valid")
		s["Binding"].(map[string]string)["PolicyVersion"] = "different"
		if err := insert(db, s); err == nil {
			t.Fatal("changed binding accepted")
		}
	})
	t.Run("reject self approval", func(t *testing.T) {
		s := approved("valid", "op-valid")
		s["Reviewer"] = "requester"
		if err := insert(db, s); err == nil {
			t.Fatal("self approval accepted")
		}
	})
	// Use a separate identity so earlier RED failures cannot poison this test.
	mustInsert(snapshot("race", "op-race", 1, "PENDING"))
	t.Run("two pools one decision", func(t *testing.T) {
		ch := make(chan error, 2)
		for i, conn := range []*sql.DB{db, other} {
			s := approved("race", "op-race")
			s["DecisionID"] = fmt.Sprintf("decision-%d", i)
			go func(conn *sql.DB, s map[string]any) { ch <- insert(conn, s) }(conn, s)
		}
		a, b := <-ch, <-ch
		if (a == nil) == (b == nil) {
			t.Fatalf("want one winner, got %v and %v", a, b)
		}
	})
	t.Run("preserve approval on revocation", func(t *testing.T) {
		mustInsert(snapshot("revoke", "op-revoke", 1, "PENDING"))
		mustInsert(approved("revoke", "op-revoke"))
		s := approved("revoke", "op-revoke")
		s["Revision"], s["RevocationID"], s["RevokedBy"], s["RevokedAt"] = 3, "revoke-1", "admin", now
		bad := approved("revoke", "op-revoke")
		bad["Revision"], bad["RevocationID"], bad["RevokedBy"], bad["RevokedAt"] = 3, "revoke-1", "admin", now
		bad["Reviewer"] = "rewritten"
		if err := insert(db, bad); err == nil {
			t.Fatal("revocation rewrote decision")
		}
		mustInsert(s)
	})
	t.Run("reject expired decision", func(t *testing.T) {
		s := snapshot("expired", "op-expired", 1, "PENDING")
		s["CreatedAt"], s["ExpiresAt"] = now.Add(-time.Minute), now.Add(-time.Second)
		// Expired initial rows must also be rejected. If a historical pending
		// row is accepted, the backdated decision must still be rejected.
		if err := insert(db, s); err != nil {
			return
		}
		s["Revision"], s["Status"], s["DecisionID"], s["Reviewer"], s["DecidedAt"] = 2, "APPROVED", "d", "reviewer", now.Add(-2*time.Second)
		if err := insert(db, s); err == nil {
			t.Fatal("backdated expired decision accepted")
		}
	})
	t.Run("reject history deletion", func(t *testing.T) {
		if _, err := db.ExecContext(ctx, "DELETE FROM "+table); err == nil {
			t.Fatal("history deletion accepted")
		}
	})
}
