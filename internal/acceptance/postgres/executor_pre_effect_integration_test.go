package postgres

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/avaargsh/EngageGuard/internal/action"
	"github.com/avaargsh/EngageGuard/internal/executorpep"
)

// localCurrentAuthority is intentionally a test-only stand-in for still-missing
// independently authenticated Runtime/Decision/ACP/Approval adapters.
// Success here is necessary-only local integration, never an effect grant.
type localCurrentAuthority struct {
	calls int
}

func (a *localCurrentAuthority) VerifyCurrent(_ context.Context, _, _, _ string, _ action.WorkspaceWrite) error {
	a.calls++
	return nil
}

// mutatingCurrentAuthority represents a change in Guard-owned durable state
// after the first successful live/ledger pair and before the final one.
// This is still a test stub, NOT an authenticated policy authority.
type mutatingCurrentAuthority struct {
	calls    int
	onSecond func() error
}

func (a *mutatingCurrentAuthority) VerifyCurrent(_ context.Context, _, _, _ string, _ action.WorkspaceWrite) error {
	a.calls++
	if a.calls == 2 && a.onSecond != nil {
		return a.onSecond()
	}
	return nil
}

func signedExecutorTestIdentity(t *testing.T) (*x509.Certificate, tls.Certificate) {
	t.Helper()
	now := time.Now()
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rootTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(71),
		Subject:      pkix.Name{CommonName: "integration-only-executor-root"},
		NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(2 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	rootDER, err := x509.CreateCertificate(rand.Reader, rootTemplate, rootTemplate, rootKey.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	uri, err := url.Parse("spiffe://platform.example/ns/sandbox/sa/executor")
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(72),
		NotBefore:    now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:        []*url.URL{uri},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, root, leafKey.Public(), rootKey)
	if err != nil {
		t.Fatal(err)
	}
	return root, tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}
}

func signedExecutorTestPeer(t *testing.T) (*x509.Certificate, *tls.ConnectionState) {
	t.Helper()
	root, identity := signedExecutorTestIdentity(t)
	leaf, err := x509.ParseCertificate(identity.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		t.Fatal(err)
	}
	return root, &tls.ConnectionState{
		HandshakeComplete: true, Version: tls.VersionTLS13,
		PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: chains,
	}
}

// Exercise a real loopback TLS 1.3 connection. The test-only handler runs
// the gate on the transport's actual verified ConnectionState, never on
// synthetic headers or a caller-supplied certificate structure.
func executorNetworkGateCheck(t *testing.T, ctx context.Context, root *x509.Certificate, identity tls.Certificate, check func(*tls.ConnectionState) error) error {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(root)
	outcome := make(chan error, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || !r.TLS.HandshakeComplete || len(r.TLS.VerifiedChains) == 0 {
			outcome <- errors.New("missing verified TLS 1.3 peer")
		} else {
			outcome <- check(r.TLS)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs:  roots,
	}
	server.StartTLS()
	defer server.Close()

	transport := server.Client().Transport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	transport.TLSClientConfig.MinVersion = tls.VersionTLS13
	transport.TLSClientConfig.MaxVersion = tls.VersionTLS13
	client := &http.Client{Transport: transport}
	request := func() (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
		if err != nil {
			return nil, err
		}
		return client.Do(req)
	}
	// A client without a certificate must fail at the transport boundary,
	// before the test handler can reach any live authority or ledger.
	if response, err := request(); err == nil {
		response.Body.Close()
		t.Fatal("mTLS endpoint accepted a client without a certificate")
	}
	select {
	case <-outcome:
		t.Fatal("unauthenticated request reached the gate handler")
	default:
	}

	// Use a fresh transport rather than changing a TLS config in use.
	authenticated := transport.Clone()
	authenticated.TLSClientConfig.Certificates = []tls.Certificate{identity}
	defer authenticated.CloseIdleConnections()
	client.Transport = authenticated
	response, err := request()
	if err != nil {
		t.Fatalf("authenticated TLS 1.3 request: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent || response.TLS == nil || response.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("unexpected test endpoint response: %d", response.StatusCode)
	}
	select {
	case result := <-outcome:
		return result
	case <-ctx.Done():
		t.Fatalf("missing gate result: %v", ctx.Err())
		return ctx.Err()
	}
}

func TestExecutorNecessaryGateAgainstRealPostgresClaimRevokeAndUnknown(t *testing.T) {
	for _, scenario := range []string{"claimed", "unclaimed", "revoked", "unknown", "different-content"} {
		t.Run(scenario, func(t *testing.T) {
			store, resolved, permitID := seededWorkspacePermit(t)
			ctx := context.Background()
			root, peer := signedExecutorTestPeer(t)
			live := &localCurrentAuthority{}
			gate, err := executorpep.NewGate(executorpep.Binding{
				ExecutorSPIFFEID: "spiffe://platform.example/ns/sandbox/sa/executor",
				TenantID:         "tenant-a", Audience: "trusted-workspace-executor", ClientRoot: root,
			}, store, live)
			if err != nil {
				t.Fatal(err)
			}
			// A fabricated Attempt UUID is rejected while the Permit is ISSUED.
			attemptID := "10000000-0000-4000-8000-000000000002"
			if scenario != "unclaimed" {
				intent, err := store.ClaimAuthorizedIntent(ctx, permitID, resolved)
				if err != nil {
					t.Fatal(err)
				}
				attemptID = intent.AttemptID
			}
			switch scenario {
			case "revoked":
				revoked, err := store.RevokeScopedPermit(ctx, resolved.TenantID, permitID,
					"executor-gate-test-revoke", "SECURITY_RESPONSE")
				if err != nil || !revoked {
					t.Fatalf("revoke claimed Permit: %t %v", revoked, err)
				}
			case "unknown":
				if _, err := store.MarkDispatchUnknown(ctx, resolved.TenantID, resolved.OperationID,
					attemptID, "ACK_LOST"); err != nil {
					t.Fatal(err)
				}
			case "different-content":
				resolved.ContentDigest = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
			}
			err = gate.Check(ctx, peer, permitID, attemptID, resolved)
			if scenario == "claimed" {
				if err != nil || live.calls != 2 {
					t.Fatalf("intact real PG claim not observed twice: err=%v live=%d", err, live.calls)
				}
			} else if !errors.Is(err, executorpep.ErrBlocked) {
				t.Fatalf("unclaimed, revoked, UNKNOWN or changed action accepted: scenario=%s err=%v", scenario, err)
			}
			// The gate only reads Guard state. No executor effect is possible.
		})
	}
}

func TestExecutorNecessaryGateDeniesPostFirstLedgerRevocationAndLostACK(t *testing.T) {
	for _, scenario := range []string{"revoke-between-checks", "unknown-between-checks"} {
		t.Run(scenario, func(t *testing.T) {
			store, resolved, permitID := seededWorkspacePermit(t)
			ctx := context.Background()
			intent, err := store.ClaimAuthorizedIntent(ctx, permitID, resolved)
			if err != nil {
				t.Fatal(err)
			}
			root, peer := signedExecutorTestPeer(t)
			live := &mutatingCurrentAuthority{}
			live.onSecond = func() error {
				switch scenario {
				case "revoke-between-checks":
					revoked, err := store.RevokeScopedPermit(ctx, resolved.TenantID,
						permitID, "between-ledger-pairs", "SECURITY_RESPONSE")
					if err != nil {
						return err
					}
					if !revoked {
						return errors.New("test precondition: permit must be revoked")
					}
				case "unknown-between-checks":
					_, err := store.MarkDispatchUnknown(ctx, resolved.TenantID,
						resolved.OperationID, intent.AttemptID, "ACK_LOST")
					return err
				}
				return nil
			}
			gate, err := executorpep.NewGate(executorpep.Binding{
				ExecutorSPIFFEID: "spiffe://platform.example/ns/sandbox/sa/executor",
				TenantID:         "tenant-a", Audience: "trusted-workspace-executor",
				ClientRoot: root,
			}, store, live)
			if err != nil {
				t.Fatal(err)
			}
			if err := gate.Check(ctx, peer, permitID, intent.AttemptID,
				resolved); !errors.Is(err, executorpep.ErrBlocked) {
				t.Fatalf("state changed between necessary reads but passed: scenario=%s err=%v", scenario, err)
			}
			if live.calls != 2 {
				t.Fatalf("did not reach final live/ledger check: calls=%d", live.calls)
			}
			// Recovery is an observation, not a fresh execution right.
			recovered, err := store.GetDispatchState(ctx, resolved.TenantID,
				resolved.OperationID, intent.AttemptID)
			if err != nil {
				t.Fatal(err)
			}
			wantState, wantReason := "DISPATCHING", ""
			if scenario == "unknown-between-checks" {
				wantState, wantReason = "UNKNOWN", "ACK_LOST"
			}
			if recovered.State != wantState || recovered.Reason != wantReason ||
				recovered.AttemptID != intent.AttemptID || recovered.PermitID != permitID {
				t.Fatalf("recovery lost exact committed attempt: %+v", recovered)
			}
			if _, err := store.ClaimAuthorizedIntent(ctx, permitID, resolved); !errors.Is(err, ErrPermitAlreadyClaimed) {
				t.Fatalf("recovered or revoked attempt could be claimed again: %v", err)
			}
			var audits int
			if err := store.db.QueryRowContext(ctx,
				"SELECT count(*) FROM guard_execution_audit WHERE permit_id=$1::uuid AND attempt_id=$2::uuid AND event_type='guard.operation.dispatching.v1'",
				permitID, intent.AttemptID).Scan(&audits); err != nil || audits != 1 {
				t.Fatalf("immutable attempt audit duplicated or missing: count=%d err=%v", audits, err)
			}
		})
	}
}
