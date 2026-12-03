package admission

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/avaargsh/EngageGuard/internal/approval"
)

// The independent ACP fixture starts the actual reviewer handler on a
// disposable mTLS listener and changes its real PostgreSQL authority.
// Only this opt-in driver consumes the independently compiled client.
func TestExternalLiveACPReviewerClient(t *testing.T) {
	if os.Getenv("GUARD_LIVE_REVIEWER") != "1" {
		t.Skip("requires pinned external ACP reviewer authority")
	}
	required := func(name string) string {
		t.Helper()
		value := os.Getenv(name)
		if value == "" {
			t.Fatalf("missing external reviewer fixture %s", name)
		}
		return value
	}
	cert, err := tls.LoadX509KeyPair(required("GUARD_REVIEWER_CERT"), required("GUARD_REVIEWER_KEY"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	pem, err := os.ReadFile(required("GUARD_REVIEWER_ROOTS"))
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		t.Fatal("missing reviewer authority trust anchor")
	}
	p := approval.Principal{TenantID: "tenant-a", ActorID: "reviewer-1"}
	client, err := NewACPReviewerClient(required("GUARD_REVIEWER_ORIGIN"),
		"spiffe://reviewer.test/ns/acp/sa/authority", p.TenantID, roots, cert)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	const operation = "11111111-1111-4111-8111-111111111111"
	hash := strings.Repeat("a", 64)
	ctx := context.Background()
	check := func(p approval.Principal, op, digest string, permission approval.Permission, want error) {
		t.Helper()
		if got := client.AuthorizeReviewer(ctx, p, op, digest, permission); !errors.Is(got, want) {
			t.Fatalf("reviewer permission %s: got %v want %v", permission, got, want)
		}
	}
	phase := required("GUARD_REVIEWER_PHASE")
	switch phase {
	case "absent", "revoked":
		check(p, operation, hash, approval.DecidePermission, approval.ErrForbidden)
	case "acl_drift":
		check(p, operation, hash, approval.DecidePermission, approval.ErrAuthority)
	case "active", "restored":
		check(p, operation, hash, approval.DecidePermission, nil)
		check(p, operation, hash, approval.DecidePermission, nil)
		other := p
		other.ActorID = "different-reviewer"
		check(other, operation, hash, approval.DecidePermission, approval.ErrForbidden)
		check(p, "11111111-1111-4111-8111-111111111112", hash, approval.DecidePermission, approval.ErrForbidden)
		check(p, operation, strings.Repeat("b", 64), approval.DecidePermission, approval.ErrForbidden)
		check(p, operation, hash, approval.QueryPermission, approval.ErrForbidden)
		check(p, operation, hash, approval.RevokePermission, approval.ErrForbidden)
	default:
		t.Fatal("invalid external reviewer fixture phase")
	}
	t.Logf("GUARD_LIVE_REVIEWER_PASS phase=%s", phase)
}
