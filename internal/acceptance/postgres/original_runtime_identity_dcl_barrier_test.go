package postgres

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

// The barrier waits for the exact business SQL to be blocked by our
// independent admin transaction. A preflight catalog query blocked instead
// is not proof that the postflight fence ran. No production hook is needed.
func runOriginalIdentityDCLBarrier(t *testing.T, db *sql.DB, role, table, queryFragment, grant, revoke string, call func(context.Context) error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	barrier, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer barrier.Rollback()
	if _, err := barrier.ExecContext(ctx, "LOCK TABLE "+table+" IN ACCESS EXCLUSIVE MODE"); err != nil {
		t.Fatal(err)
	}
	var blocker int
	if err := barrier.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&blocker); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- call(ctx) }()
	// Every exit releases the barrier and drains the worker before fixture
	// cleanup. The result channel is buffered so cancellation cannot leak it.
	drained := false
	defer func() {
		cancel()
		_ = barrier.Rollback()
		if !drained {
			<-done
		}
	}()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		var blocked bool
		err := db.QueryRowContext(ctx, `
			SELECT EXISTS (
			    SELECT 1 FROM pg_catalog.pg_stat_activity a
			    WHERE a.usename=$1 AND a.wait_event_type='Lock'
			      AND $2=ANY(pg_catalog.pg_blocking_pids(a.pid))
			      AND pg_catalog.strpos(a.query,$3)>0
			)`, role, blocker, queryFragment).Scan(&blocked)
		if err != nil {
			t.Fatalf("observe exact SQL barrier: %v", err)
		}
		if blocked {
			break
		}
		select {
		case err := <-done:
			drained = true
			t.Fatalf("worker returned before business SQL barrier: %v", err)
		case <-ctx.Done():
			t.Fatalf("business SQL never reached barrier: %s: %v", queryFragment, ctx.Err())
		case <-ticker.C:
		}
	}

	// Commit DCL from a different connection while the worker is blocked.
	// The grant is on an unrelated Permit relation, not the locked table.
	if _, err := db.ExecContext(ctx, grant); err != nil {
		t.Fatalf("inject committed DCL: %v", err)
	}
	defer func() {
		restoreCtx, restoreCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer restoreCancel()
		if _, err := db.ExecContext(restoreCtx, revoke); err != nil {
			t.Errorf("restore disposable ACL: %v", err)
		}
	}()
	if err := barrier.Commit(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		drained = true
		if !errors.Is(err, ErrOriginalIdentityRoleUnsafe) {
			t.Fatalf("postflight did not deny committed mid-transaction DCL: %v", err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	t.Logf("confirmed mid-transaction DCL at %s", strings.TrimSpace(queryFragment))
}
