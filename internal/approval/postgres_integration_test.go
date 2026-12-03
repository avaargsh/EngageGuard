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

func TestPostgresApprovalIndependentPools(t *testing.T) {
	dsn := os.Getenv("GUARD_PG_DSN")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	cfg.DefaultQueryExecMode = pgx.QueryExecModeSimpleProtocol
	db := stdlib.OpenDB(*cfg)
	defer db.Close()
	other := stdlib.OpenDB(*cfg)
	defer other.Close()
	schema := fmt.Sprintf("approval_test_%d", time.Now().UnixNano())
	q := `"` + schema + `"`
	if _, err = db.ExecContext(ctx, `CREATE SCHEMA `+q); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, e := db.ExecContext(context.Background(), `DROP SCHEMA `+q+` CASCADE`); e != nil {
			t.Error(e)
		}
	}()
	migration, err := os.ReadFile("testdata/approval_candidate.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.ExecContext(ctx, strings.ReplaceAll(string(migration), "__SCHEMA__", q)); err != nil {
		t.Fatal(err)
	}
	a, err := NewPostgres(db, schema)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewPostgres(other, schema)
	if err != nil {
		t.Fatal(err)
	}
	binding := Binding{"tenant", "operation", strings.Repeat("a", 64), "p1"}
	var now time.Time
	if err = db.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	expiry := now.Add(time.Minute).Truncate(time.Microsecond)
	r, err := a.Create(ctx, binding, "approval", "requester", expiry)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := b.Create(ctx, binding, r.ID, r.Requester, expiry)
	if err != nil || replay != r {
		t.Fatalf("create replay: %+v %v", replay, err)
	}
	if _, err = b.Create(ctx, binding, "duplicate", r.Requester, expiry); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate operation: %v", err)
	}
	type result struct {
		r Record
		e error
		d Decision
	}
	ch := make(chan result, 2)
	for i, p := range []*Postgres{a, b} {
		d := Decision{ID: fmt.Sprintf("d%d", i), ApprovalID: r.ID, Binding: binding, Reviewer: fmt.Sprintf("reviewer%d", i), Outcome: Approved}
		go func(p *Postgres, d Decision) { v, e := p.Ledger().Decide(ctx, d, 1); ch <- result{v, e, d} }(p, d)
	}
	x, y := <-ch, <-ch
	if x.e != nil {
		x, y = y, x
	}
	if x.e != nil || !errors.Is(y.e, ErrConflict) {
		t.Fatalf("parallel: %v %v", x.e, y.e)
	}
	fresh, err := b.Get(ctx, binding, r.ID)
	if err != nil || fresh != x.r {
		t.Fatalf("read: %+v %v", fresh, err)
	}
	v := Revocation{ID: "revocation", ApprovalID: r.ID, Binding: binding, Actor: "admin"}
	revoked, err := b.Ledger().Revoke(ctx, v, 2)
	if err != nil {
		t.Fatal(err)
	}
	replay, err = a.Ledger().Decide(ctx, x.d, 1)
	if err != nil || replay != revoked || replay.EffectiveApproved(now) {
		t.Fatalf("revoked replay: %+v %v", replay, err)
	}
	var n int
	if err = db.QueryRowContext(ctx, `SELECT count(*) FROM `+q+`.guard_approval_events`).Scan(&n); err != nil || n != 3 {
		t.Fatalf("events: %d %v", n, err)
	}
	if _, err = db.ExecContext(ctx, `DELETE FROM `+q+`.guard_approval_events`); err == nil {
		t.Fatal("history deletion allowed")
	}
	wrong := binding
	wrong.TenantID = "other"
	if _, err = b.Get(ctx, wrong, r.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross tenant: %v", err)
	}
}
