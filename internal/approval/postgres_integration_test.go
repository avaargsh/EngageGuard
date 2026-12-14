package approval

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/avaargsh/EngageGuard/internal/action"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// A fresh mTLS connection and service instance query the same persistent
// approval using only the operation identifier. The authority is deliberately
// a test fixture; TLS, handler, service and independent PostgreSQL pools are real.
func assertOperationRecovery(t *testing.T, store *Postgres, resolved action.ActionRequest, want Record, root *x509.Certificate, cert, serverCert tls.Certificate) {
	t.Helper()
	const reviewer = "spiffe://review.example/reviewer/alice"
	identity, err := NewMTLSReviewIdentity("review.example", map[string]Principal{
		reviewer: {TenantID: resolved.TenantID, ActorID: "alice"},
	}, root)
	if err != nil {
		t.Fatal(err)
	}
	authority := &testReviewAuthority{a: resolved}
	handler, err := identity.Handler(authority, store)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(handler)
	cas := x509.NewCertPool()
	cas.AddCert(root)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: cas, Certificates: []tls.Certificate{serverCert}}
	server.StartTLS()
	defer server.Close()
	base := server.Client().Transport.(*http.Transport).Clone()
	base.TLSClientConfig.MinVersion = tls.VersionTLS13
	base.TLSClientConfig.RootCAs = cas
	base.TLSClientConfig.Certificates = []tls.Certificate{cert}
	base.DisableKeepAlives = true
	defer base.CloseIdleConnections()
	client := &http.Client{Transport: base, Timeout: 5 * time.Second}
	body, err := json.Marshal(queryOperationRequest{OperationID: resolved.OperationID})
	if err != nil {
		t.Fatal(err)
	}
	response, err := client.Post(server.URL+"/internal/v1/approvals:query-operation", "application/json", strings.NewReader(string(body)))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("reconnect returned HTTP %d", response.StatusCode)
	}
	var got reviewReceipt
	if err := json.NewDecoder(response.Body).Decode(&got); err != nil {
		t.Fatal(err)
	}
	expires, err := time.Parse(time.RFC3339Nano, got.ExpiresAt)
	if err != nil || got.OperationID != resolved.OperationID || got.ApprovalID != want.ID || got.Status != want.Status || got.Revision != want.Revision || got.Revoked != !want.RevokedAt.IsZero() || !expires.Equal(want.ExpiresAt) {
		t.Fatalf("reconnect returned unexpected durable receipt: %+v want %+v", got, want)
	}
	if binary := os.Getenv("ACP_APPROVAL_CLI_BIN"); binary != "" {
		assertACPApprovalStatusCLI(t, binary, server.URL, root, cert, got)
	}
}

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
	resolved := reviewActionFixture()
	resolved.TenantID, resolved.OperationID = "tenant", "operation"
	hash, err := action.ActionHash(resolved)
	if err != nil {
		t.Fatal(err)
	}
	binding := Binding{resolved.TenantID, resolved.OperationID, hash, resolved.PolicyVersion}
	var now time.Time
	if err = db.QueryRowContext(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	expiry := now.Add(time.Minute).Truncate(time.Microsecond)
	r, err := a.Create(ctx, binding, "approval", "requester", expiry)
	if err != nil {
		t.Fatal(err)
	}
	root, rootKey, _ := reviewTestCert(t, nil, nil, "")
	_, _, credential := reviewTestCert(t, root, rootKey, "spiffe://review.example/reviewer/alice")
	serverCert := approvalCLIServerCertificate(t, root, rootKey)
	t.Run("operation_reconnect_pending", func(t *testing.T) {
		assertOperationRecovery(t, a, resolved, r, root, credential, serverCert)
		assertOperationRecovery(t, b, resolved, r, root, credential, serverCert)
		for _, tc := range []struct {
			name   string
			change func(*Binding)
		}{
			{"tenant", func(b *Binding) { b.TenantID = "other" }},
			{"operation", func(b *Binding) { b.OperationID = "unknown" }},
			{"action", func(b *Binding) { b.ActionHash = strings.Repeat("0", 64) }},
			{"policy", func(b *Binding) { b.PolicyVersion = "old" }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				wrong := binding
				tc.change(&wrong)
				if got, err := b.GetByOperation(ctx, wrong); !errors.Is(err, ErrNotFound) || got != (Record{}) {
					t.Fatalf("scope mismatch disclosed approval: %+v %v", got, err)
				}
			})
		}
	})
	t.Run("effective_pending", func(t *testing.T) {
		got, err := b.GetEffectiveApproved(ctx, binding, r.ID)
		if !errors.Is(err, ErrInactive) || got != (Record{}) {
			t.Fatalf("pending approval became effective: %+v %v", got, err)
		}
	})
	replay, err := b.Create(ctx, binding, r.ID, r.Requester, expiry)
	if err != nil || replay != r {
		t.Fatalf("create replay: %+v %v", replay, err)
	}
	if _, err = b.Create(ctx, binding, "duplicate", r.Requester, expiry); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate operation: %v", err)
	}
	t.Run("identity_postflight_before_decision", func(t *testing.T) {
		i := &testIdentity{p: Principal{TenantID: binding.TenantID, ActorID: "reviewer"}}
		authority := &testReviewAuthority{a: resolved, afterResolve: func() { i.err = ErrUnauthenticated }}
		service, err := NewService(i, authority, a)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := service.Decide(ctx, binding.OperationID, r.ID, "expired-decision", Approved, 1); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("expired reviewer decision: %v", err)
		}
		got, err := b.Get(ctx, binding, r.ID)
		if err != nil || got != r {
			t.Fatalf("decision changed durable pending record: %+v %v", got, err)
		}
		var n int
		if err := other.QueryRowContext(ctx, `SELECT count(*) FROM `+q+`.guard_approval_events`).Scan(&n); err != nil || n != 1 {
			t.Fatalf("decision appended events: %d %v", n, err)
		}
	})
	if t.Failed() {
		return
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
	t.Run("operation_reconnect_approved", func(t *testing.T) {
		assertOperationRecovery(t, b, resolved, x.r, root, credential, serverCert)
	})
	t.Run("effective_approved", func(t *testing.T) {
		got, err := b.GetEffectiveApproved(ctx, binding, r.ID)
		if err != nil || got != x.r {
			t.Fatalf("effective approval differs from durable decision: %+v %v", got, err)
		}
		wrong := binding
		wrong.ActionHash = strings.Repeat("0", 64)
		if got, err := b.GetEffectiveApproved(ctx, wrong, r.ID); err == nil || got != (Record{}) {
			t.Fatalf("different action obtained an approval: %+v %v", got, err)
		}
	})
	t.Run("identity_postflight_before_revocation", func(t *testing.T) {
		i := &testIdentity{p: Principal{TenantID: binding.TenantID, ActorID: "admin"}}
		authority := &testReviewAuthority{a: resolved, afterResolve: func() { i.p.ActorID = "other-admin" }}
		service, err := NewService(i, authority, b)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := service.Revoke(ctx, binding.OperationID, r.ID, "stale-revocation", 2); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("changed reviewer revocation: %v", err)
		}
		got, err := a.Get(ctx, binding, r.ID)
		if err != nil || got != x.r {
			t.Fatalf("revocation changed durable approved record: %+v %v", got, err)
		}
		var n int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM `+q+`.guard_approval_events`).Scan(&n); err != nil || n != 2 {
			t.Fatalf("revocation appended events: %d %v", n, err)
		}
	})
	if t.Failed() {
		return
	}
	// A fresh reviewer may revoke, and the independent pool must observe
	// the same immutable decision and revocation when retrying the decision.
	service, err := NewService(&testIdentity{p: Principal{TenantID: binding.TenantID, ActorID: "admin"}}, &testReviewAuthority{a: resolved}, b)
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := service.Revoke(ctx, binding.OperationID, r.ID, "revocation", 2)
	if err != nil {
		t.Fatal(err)
	}
	if revoked.Revision != 3 || revoked.DecisionID != x.r.DecisionID || revoked.Reviewer != x.r.Reviewer ||
		revoked.RevocationID != "revocation" || revoked.RevokedBy != "admin" || revoked.RevokedAt.IsZero() ||
		!x.r.EffectiveApproved(x.r.DecidedAt) || revoked.EffectiveApproved(revoked.RevokedAt) {
		t.Fatalf("fresh reviewer did not preserve and revoke approval: %+v", revoked)
	}
	replay, err = a.Ledger().Decide(ctx, x.d, 1)
	if err != nil || replay != revoked || replay.EffectiveApproved(revoked.RevokedAt) {
		t.Fatalf("revoked replay: %+v %v", replay, err)
	}
	t.Run("operation_reconnect_revoked", func(t *testing.T) {
		assertOperationRecovery(t, a, resolved, revoked, root, credential, serverCert)
	})
	t.Run("effective_revoked", func(t *testing.T) {
		got, err := a.GetEffectiveApproved(ctx, binding, r.ID)
		if !errors.Is(err, ErrInactive) || got != (Record{}) {
			t.Fatalf("historical approved replay remained effective: %+v %v", got, err)
		}
		historical, err := a.Get(ctx, binding, r.ID)
		if err != nil || historical != revoked || historical.Status != Approved {
			t.Fatalf("effective read rewrote historical decision: %+v %v", historical, err)
		}
	})
	var n int
	if err = db.QueryRowContext(ctx, `SELECT count(*) FROM `+q+`.guard_approval_events`).Scan(&n); err != nil || n != 3 {
		t.Fatalf("events: %d %v", n, err)
	}
	if _, err = db.ExecContext(ctx, `DELETE FROM `+q+`.guard_approval_events`); err == nil {
		t.Fatal("history deletion allowed")
	}
	wrong := binding
	wrong.TenantID = "other"
	if got, err := b.GetEffectiveApproved(ctx, wrong, r.ID); !errors.Is(err, ErrNotFound) || got != (Record{}) {
		t.Fatalf("cross tenant effective approval: %+v %v", got, err)
	}
	if _, err = b.Get(ctx, wrong, r.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cross tenant: %v", err)
	}
}
