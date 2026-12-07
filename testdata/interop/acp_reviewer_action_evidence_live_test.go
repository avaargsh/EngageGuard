// Test-only client copied into an ephemeral pinned ACP source checkout.
package admission

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestExternalGuardActionEvidenceClientLive(t *testing.T) {
	if os.Getenv("ACP_LIVE_ACTION_EVIDENCE") != "1" {
		t.Skip("requires independent Guard evidence listener")
	}
	required := func(name string) string {
		t.Helper()
		v := os.Getenv(name)
		if v == "" {
			t.Fatalf("missing interop configuration %s", name)
		}
		return v
	}
	var wire guardReviewerActionRequest
	if err := json.NewDecoder(os.Stdin).Decode(&wire); err != nil {
		t.Fatal(err)
	}
	q := ReviewerActionEvidenceRequest{
		RequestID:       wire.RequestID,
		Challenge:       wire.Challenge,
		IssuerPrincipal: wire.IssuerPrincipal,
		Intent: ReviewerGrantIntent{
			TenantID: wire.Intent.TenantID, ProjectID: wire.Intent.ProjectID,
			PrincipalID: wire.Intent.PrincipalID, ClientID: wire.Intent.ClientID,
			OperationID: wire.Intent.OperationID, ActionHash: wire.Intent.ActionHash,
			Permission: wire.Intent.Permission, PolicyRevision: wire.Intent.PolicyRevision,
			Command: wire.Intent.Command, ExpiresAt: wire.Intent.ExpiresAt,
		},
	}
	dir := required("ACP_ACTION_EVIDENCE_CERT_DIR")
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "client.crt"), filepath.Join(dir, "client.key"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	pem, err := os.ReadFile(filepath.Join(dir, "ca.crt"))
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		t.Fatal("missing disposable mTLS CA")
	}
	const server = "spiffe://reviewer.test/ns/guard/sa/engageguard"
	const peer = "spiffe://reviewer.test/ns/acp/sa/authority"
	client, err := NewGuardReviewerActionEvidenceClient(required("ACP_ACTION_EVIDENCE_ORIGIN"), server, peer, q.Intent.TenantID, roots, cert)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	receipt, err := client.ResolveReviewerActionEvidence(ctx, nil, q)
	if err != nil || receipt.Request != q || receipt.SourceDigest != required("ACP_ACTION_EVIDENCE_DIGEST") || !receipt.ExpiresAt.After(time.Now()) || receipt.ExpiresAt.After(q.Intent.ExpiresAt) {
		t.Fatalf("exact Guard receipt rejected: %+v %v", receipt, err)
	}
	fresh := q
	fresh.Challenge = strings.Repeat("e", 32)
	second, err := client.ResolveReviewerActionEvidence(ctx, nil, fresh)
	if err != nil || second.Request != fresh || second.SourceDigest == receipt.SourceDigest {
		t.Fatalf("fresh challenge not bound: %+v %v", second, err)
	}
	t.Run("short_intent", func(t *testing.T) {
		short := q
		short.Intent.ExpiresAt = time.Now().UTC().Truncate(time.Microsecond).Add(15 * time.Second)
		got, err := client.ResolveReviewerActionEvidence(ctx, nil, short)
		if err != nil || got.Request != short || !got.ExpiresAt.After(time.Now()) || !got.ExpiresAt.Equal(short.Intent.ExpiresAt) {
			t.Fatalf("Guard receipt did not clamp to intent deadline: %+v %v", got, err)
		}
	})
	t.Run("revoke", func(t *testing.T) {
		revoke := q
		revoke.Intent.Command = "revoke"
		revoke.Intent.ExpiresAt = time.Time{}
		got, err := client.ResolveReviewerActionEvidence(ctx, nil, revoke)
		if err != nil || got.Request != revoke || !got.ExpiresAt.After(time.Now()) || got.SourceDigest == receipt.SourceDigest {
			t.Fatalf("revoke evidence not independently bound: %+v %v", got, err)
		}
	})
	for _, tc := range []struct {
		name   string
		mutate func(*ReviewerActionEvidenceRequest)
	}{
		{"wrong_hash", func(r *ReviewerActionEvidenceRequest) { r.Intent.ActionHash = strings.Repeat("0", 64) }},
		{"unknown_operation", func(r *ReviewerActionEvidenceRequest) { r.Intent.OperationID = "33333333-3333-4333-8333-333333333333" }},
		{"self_grant", func(r *ReviewerActionEvidenceRequest) { r.IssuerPrincipal = r.Intent.PrincipalID }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := q
			tc.mutate(&bad)
			if _, err := client.ResolveReviewerActionEvidence(ctx, nil, bad); !errors.Is(err, ErrPolicyDenied) {
				t.Fatalf("unbound evidence request returned %v", err)
			}
		})
	}
	wrong, err := NewGuardReviewerActionEvidenceClient(required("ACP_ACTION_EVIDENCE_ORIGIN"), "spiffe://reviewer.test/ns/guard/sa/other", peer, q.Intent.TenantID, roots, cert)
	if err != nil {
		t.Fatal(err)
	}
	defer wrong.CloseIdleConnections()
	if _, err := wrong.ResolveReviewerActionEvidence(ctx, nil, q); !errors.Is(err, ErrPolicyUnavailable) {
		t.Fatalf("wrong Guard SPIFFE identity returned %v", err)
	}
	t.Log("ACP_ACTION_EVIDENCE_CLIENT_LIVE_PASS exact_receipt=true fresh_challenge=true wrong_hash=denied unknown_operation=denied self_grant=denied wrong_server=unavailable")
}
