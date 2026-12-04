package approval

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// A matching migration checksum is not sufficient when the live ledger
// catalog has drifted. These are isolated disposable-schema RED cases.
func TestApprovalAdapterRejectsCatalogDrift(t *testing.T) {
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
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	raw, err := os.ReadFile("testdata/approval_candidate.sql")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		ddl  string
	}{
		{"disabled append trigger", "ALTER TABLE __SCHEMA__.guard_approval_events DISABLE TRIGGER guard_approval_validate_append"},
		{"disabled rewrite trigger", "ALTER TABLE __SCHEMA__.guard_approval_events DISABLE TRIGGER guard_approval_no_rewrite"},
		{"missing operation unique index", "DROP INDEX __SCHEMA__.guard_approval_operation_once"},
		{"incorrect partial unique predicate", "DROP INDEX __SCHEMA__.guard_approval_operation_once; CREATE UNIQUE INDEX guard_approval_operation_once ON __SCHEMA__.guard_approval_events (tenant_id,operation_id) WHERE revision=2"},
		{"replaced trigger function", "CREATE OR REPLACE FUNCTION __SCHEMA__.guard_approval_validate_append() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$ BEGIN RETURN NEW; END; $$"},
		{"wrong trigger event", "DROP TRIGGER guard_approval_validate_append ON __SCHEMA__.guard_approval_events; CREATE TRIGGER guard_approval_validate_append BEFORE UPDATE ON __SCHEMA__.guard_approval_events FOR EACH ROW EXECUTE FUNCTION __SCHEMA__.guard_approval_validate_append()"},
		{"origin-only append trigger", "ALTER TABLE __SCHEMA__.guard_approval_events ENABLE TRIGGER guard_approval_validate_append"},
		{"removed primary key", "ALTER TABLE __SCHEMA__.guard_approval_events DROP CONSTRAINT guard_approval_events_pkey"},
		{"unlogged event table", "ALTER TABLE __SCHEMA__.guard_approval_events SET UNLOGGED"},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			schema := fmt.Sprintf("approval_catalog_%d_%d", time.Now().UnixNano(), i)
			q := "\"" + schema + "\""
			exec := func(statement string) {
				t.Helper()
				if _, err := db.ExecContext(ctx, strings.ReplaceAll(statement, "__SCHEMA__", q)); err != nil {
					t.Fatal(err)
				}
			}
			exec("CREATE SCHEMA __SCHEMA__")
			defer func() {
				if _, err := db.ExecContext(context.Background(), "DROP SCHEMA "+q+" CASCADE"); err != nil {
					t.Error(err)
				}
			}()
			exec(string(raw))
			adapter, err := NewPostgres(db, schema)
			if err != nil {
				t.Fatal(err)
			}
			b := Binding{TenantID: "tenant-a", OperationID: "op1", ActionHash: strings.Repeat("a", 64), PolicyVersion: "p1"}
			var now time.Time
			if err := db.QueryRowContext(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
				t.Fatal(err)
			}
			expiry := now.Add(time.Minute).Truncate(time.Microsecond)
			// Prove the same adapter and source work before introducing drift.
			first, err := adapter.Create(ctx, b, "approval1", "requester", expiry)
			if err != nil || first.Revision != 1 {
				t.Fatalf("baseline create failed: %+v %v", first, err)
			}
			exec(tc.ddl)
			// Reads must fail closed as well: a historical APPROVED result
			// from a drifted relation must not be trusted by future callers.
			if _, err := adapter.Get(ctx, b, first.ID); !errors.Is(err, ErrApprovalCatalogDrift) {
				t.Errorf("Get must reject catalog drift: %v", err)
			}
			if got, err := adapter.GetByOperation(ctx, b); !errors.Is(err, ErrApprovalCatalogDrift) || got != (Record{}) {
				t.Errorf("GetByOperation must reject catalog drift: %+v %v", got, err)
			}
			b.OperationID = "op2"
			if _, err := adapter.Create(ctx, b, "approval2", "requester", expiry); !errors.Is(err, ErrApprovalCatalogDrift) {
				t.Errorf("Create must reject catalog drift: %v", err)
			}
			var n int
			if err := db.QueryRowContext(ctx, "SELECT count(*) FROM "+q+".guard_approval_events").Scan(&n); err != nil || n != 1 {
				t.Errorf("drift must not append events: got %d, err=%v", n, err)
			}
		})
	}
}
