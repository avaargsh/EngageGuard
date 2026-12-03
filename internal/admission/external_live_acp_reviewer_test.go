package admission

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

func TestExternalLiveACPReviewerPermissionClient(t *testing.T) {
	if os.Getenv("GUARD_EXTERNAL_LIVE_ACP_REVIEWER") != "1" {
		t.Skip("external ACP reviewer permission authority is not configured")
	}
	read := func(name string) string {
		t.Helper()
		value := os.Getenv(name)
		if value == "" {
			t.Fatalf("missing external ACP reviewer setting %s", name)
		}
		return value
	}
	rootPEM, err := os.ReadFile(read("GUARD_ACP_REVIEWER_ROOTS"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootPEM) {
		t.Fatal("external ACP reviewer root bundle is invalid")
	}
	credential, err := tls.LoadX509KeyPair(read("GUARD_ACP_REVIEWER_CERT"), read("GUARD_ACP_REVIEWER_KEY"))
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewACPReviewerPermissionClient(
		read("GUARD_ACP_REVIEWER_ORIGIN"), read("GUARD_ACP_REVIEWER_SPIFFE"),
		read("GUARD_ACP_REVIEWER_TENANT"), roots, credential,
	)
	if err != nil {
		t.Fatalf("construct pinned ACP reviewer client: %v", err)
	}
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = client.VerifyReviewerPermission(ctx,
		read("GUARD_ACP_REVIEWER_ACTOR"), read("GUARD_ACP_REVIEWER_OPERATION"),
		read("GUARD_ACP_REVIEWER_ACTION_HASH"), read("GUARD_ACP_REVIEWER_PERMISSION"))
	switch read("GUARD_ACP_REVIEWER_EXPECT") {
	case "allow":
		if err != nil {
			t.Fatalf("live ACP reviewer permission denied: %v", err)
		}
		t.Log("ACP_REVIEWER_PERMISSION_VERIFIED")
	case "deny":
		if !errors.Is(err, ErrForbidden) {
			t.Fatalf("live ACP reviewer denial not preserved: %v", err)
		}
		t.Log("ACP_REVIEWER_PERMISSION_DENIED")
	case "unavailable":
		if !errors.Is(err, ErrAuthorityUnavailable) {
			t.Fatalf("live ACP reviewer outage did not fail closed: %v", err)
		}
		t.Log("ACP_REVIEWER_PERMISSION_UNAVAILABLE")
	default:
		t.Fatalf("invalid expected ACP reviewer result")
	}
	if strings.TrimSpace(read("GUARD_ACP_REVIEWER_SPIFFE")) == "" {
		t.Fatal("empty ACP reviewer SPIFFE identity")
	}
}
