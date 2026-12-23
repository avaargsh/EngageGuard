package admission

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/avaargsh/EngageGuard/internal/action"
	"github.com/avaargsh/EngageGuard/internal/approval"
)

const formalIssuerPeer = "spiffe://example.org/ns/acp/sa/formal-reviewer-issuer"
const formalEvidencePeer = "spiffe://example.org/ns/guard/sa/reviewer-evidence"

func waitFormalReviewerMarker(t *testing.T, ctx context.Context, path string) []byte {
	t.Helper()
	for {
		if _, err := os.Stat(filepath.Join(filepath.Dir(path), "formal-review-failed")); err == nil {
			t.Fatal("independent ACP formal reviewer controller failed")
		}
		raw, err := os.ReadFile(path)
		if err == nil && len(raw) > 0 {
			return raw
		}
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		select {
		case <-ctx.Done():
			t.Fatalf("missing formal reviewer marker %s", filepath.Base(path))
		case <-time.After(40 * time.Millisecond):
		}
	}
}

// Start the actual evidence handler on an independently pinned ACP mTLS
// client CA. The signed key of that client never leaves the ACP controller.
// The offer is only an untrusted selector; the real CLI must resolve it
// again through this handler and use its own OAuth and catalog authority.
func actualFormalReviewerAccess(t *testing.T, ctx context.Context, source *originalIdentityReviewActionSource, resolved action.ActionRequest, hash string, literal *literalGuardFront) (ReviewerPermissionSource, func()) {
	t.Helper()
	dir := os.Getenv("GUARD_COMPOSED_SYNC_DIR")
	if !filepath.IsAbs(dir) {
		t.Fatal("formal reviewer sync scope absent")
	}
	evidenceOrigin, evidenceServerCA := "", ""
	if literal == nil {
		clientCA := waitFormalReviewerMarker(t, ctx, filepath.Join(dir, "formal-review-client-ca.pem"))
		clientRoots := x509.NewCertPool()
		if !clientRoots.AppendCertsFromPEM(clientCA) {
			t.Fatal("formal reviewer client root absent")
		}
		ca, signer, _ := newTestTransportCA(t)
		now := time.Now()
		uri, _ := url.Parse(formalEvidencePeer)
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(920), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, URIs: []*url.URL{uri}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
		raw, err := x509.CreateCertificate(rand.Reader, template, ca, pub, signer)
		if err != nil {
			t.Fatal(err)
		}
		identity := tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key}
		evidence, err := NewReviewerActionEvidenceResolver(source, source)
		if err != nil {
			t.Fatal(err)
		}
		handler, err := NewReviewerActionEvidenceHandler(evidence, formalIssuerPeer, resolved.TenantID)
		if err != nil {
			t.Fatal(err)
		}
		server, err := NewReviewerActionEvidenceMTLSServer("127.0.0.1:0", handler, identity, clientRoots)
		if err != nil {
			t.Fatal(err)
		}
		if os.Getenv("GUARD_EXTERNAL_KNOWN_READ") == "1" {
			original := server.Handler
			server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				start := time.Now()
				record := httptest.NewRecorder()
				original.ServeHTTP(record, r)
				t.Logf("formal reviewer evidence response status=%d elapsed=%s", record.Code, time.Since(start))
				for key, values := range record.Header() {
					for _, v := range values {
						w.Header().Add(key, v)
					}
				}
				w.WriteHeader(record.Code)
				_, _ = w.Write(record.Body.Bytes())
			})
		}
		listener, err := net.Listen("tcp", server.Addr)
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = server.ServeTLS(listener, "", "") }()
		t.Cleanup(func() { _ = server.Close() })

		evidenceOrigin = "https://" + listener.Addr().String()
		evidenceServerCA = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))
	} else {
		evidenceOrigin, evidenceServerCA = literal.evidenceOrigin, literal.evidenceCA
	}
	offer := struct {
		RunID       string `json:"run_id"`
		OperationID string `json:"operation_id"`
		ActionHash  string `json:"action_hash"`
		Policy      string `json:"policy_revision"`
		Origin      string `json:"origin"`
		ServerCA    string `json:"server_ca"`
	}{resolved.RunID, resolved.OperationID, hash, resolved.PolicyVersion, evidenceOrigin, evidenceServerCA}
	body, err := json.Marshal(offer)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, raw []byte) {
		t.Helper()
		tmp := filepath.Join(dir, name+".tmp")
		if err := os.WriteFile(tmp, raw, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	write("formal-review-offer.json", body)
	if string(waitFormalReviewerMarker(t, ctx, filepath.Join(dir, "formal-review-ready"))) != resolved.OperationID {
		t.Fatal("formal grant belongs to different operation")
	}
	rootsPEM, err := os.ReadFile(os.Getenv("GUARD_COMPOSED_ACP_ROOTS"))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(rootsPEM) {
		t.Fatal("ACP reviewer root missing")
	}
	cert, err := tls.LoadX509KeyPair(os.Getenv("GUARD_COMPOSED_ACP_CERT"), os.Getenv("GUARD_COMPOSED_ACP_KEY"))
	if err != nil {
		t.Fatal(err)
	}
	client, err := NewACPReviewerClient(os.Getenv("GUARD_COMPOSED_ACP_ORIGIN"), os.Getenv("GUARD_COMPOSED_ACP_PEER"), resolved.TenantID, roots, cert)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.CloseIdleConnections)
	reviewer := approval.Principal{TenantID: resolved.TenantID, ActorID: "isolated-metrics-reviewer"}
	if err := client.AuthorizeReviewer(ctx, reviewer, resolved.OperationID, hash, approval.DecidePermission); err != nil {
		t.Fatalf("real formal grant not observable: %v", err)
	}
	other := reviewer
	other.ActorID = "isolated-metrics-other"
	if err := client.AuthorizeReviewer(ctx, other, resolved.OperationID, hash, approval.DecidePermission); !errors.Is(err, approval.ErrForbidden) && !errors.Is(err, ErrForbidden) {
		t.Fatalf("unauthorized reviewer accepted: %v", err)
	}
	afterApproval := func() {
		write("formal-review-approved", []byte(resolved.OperationID))
		if string(waitFormalReviewerMarker(t, ctx, filepath.Join(dir, "formal-review-revoked"))) != resolved.OperationID {
			t.Fatal("wrong grant revocation receipt")
		}
		if err := client.AuthorizeReviewer(ctx, reviewer, resolved.OperationID, hash, approval.DecidePermission); !errors.Is(err, approval.ErrForbidden) && !errors.Is(err, ErrForbidden) {
			t.Fatalf("revoked actual ACP grant still authorizes review: %v", err)
		}
		t.Logf("GUARD_ACTUAL_FORMAL_REVIEWER_PASS operation=%s actual_acp_permission=true revoked_review_denied=true existing_approval_historical=true", resolved.OperationID)
	}
	return client, afterApproval
}
