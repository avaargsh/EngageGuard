package admission

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/avaargsh/EngageGuard/internal/action"
	"github.com/avaargsh/EngageGuard/internal/executorpep"
	"github.com/avaargsh/EngageGuard/internal/issuer"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

const (
	registryFixtureID  = "spiffe://platform.example/ns/identity/sa/executor-registry"
	registryExecutorID = "spiffe://platform.example/ns/executor/sa/workspace"
)

// The registry fixture owns a separate PostgreSQL schema and SELECT-only login.
// No Guard ledger, registry writer, or effect dispatcher is exposed by its API.
func TestExecutorCredentialReadBoundaryPostgresMTLS(t *testing.T) {
	dsn := os.Getenv("GUARD_PG_DSN")
	if dsn == "" {
		t.Skip("GUARD_PG_DSN required for independent registry fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	admin := stdlib.OpenDB(*cfg)
	defer admin.Close()
	role := fmt.Sprintf("credential_reader_%d", time.Now().UnixNano())
	schema := role + "_schema"
	table := schema + ".credentials"
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := admin.ExecContext(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec("CREATE ROLE " + role + " LOGIN PASSWORD '" + role + "' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT")
	defer func() {
		if _, err := admin.ExecContext(context.Background(), "DROP ROLE "+role); err != nil {
			t.Error(err)
		}
	}()
	exec("CREATE SCHEMA " + schema)
	defer func() {
		if _, err := admin.ExecContext(context.Background(), "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Error(err)
		}
	}()
	exec("CREATE TABLE " + table + ` (
		tenant text NOT NULL, audience text NOT NULL, binding text NOT NULL,
		spiffe text NOT NULL, leaf text NOT NULL, root text NOT NULL,
		active boolean NOT NULL, revision bigint NOT NULL CHECK (revision > 0),
		expires_at timestamptz NOT NULL,
		PRIMARY KEY (tenant, audience, binding, spiffe, leaf, root))`)
	exec("GRANT USAGE ON SCHEMA " + schema + " TO " + role)
	exec("GRANT SELECT ON " + table + " TO " + role)
	readerCfg := cfg.Copy()
	readerCfg.User, readerCfg.Password = role, role
	reader := stdlib.OpenDB(*readerCfg)
	defer reader.Close()
	var readerUser string
	if err := reader.QueryRowContext(ctx, "SELECT current_user").Scan(&readerUser); err != nil || readerUser != role {
		t.Fatalf("registry reader identity: %q %v", readerUser, err)
	}
	if _, err := reader.ExecContext(ctx, "UPDATE "+table+" SET revision=revision+1"); err == nil {
		t.Fatal("registry reader can mutate lifecycle")
	}

	a := acpTestActionRequest()
	executorCA, executorSigner, executorRoots := newTestTransportCA(t)
	oldCert := newTestTLSLeaf(t, executorCA, executorSigner, true, registryExecutorID)
	newCert := newTestTLSLeaf(t, executorCA, executorSigner, true, registryExecutorID)
	oldLeaf := sha256.Sum256(oldCert.Certificate[0])
	newLeaf := sha256.Sum256(newCert.Certificate[0])
	root := sha256.Sum256(executorCA.Raw)
	if oldLeaf == newLeaf {
		t.Fatal("rotation did not create a distinct credential")
	}
	register := func(leaf [32]byte) {
		t.Helper()
		exec("INSERT INTO "+table+" VALUES ($1,$2,$3,$4,$5,$6,true,1,clock_timestamp()+interval '5 minutes')",
			a.TenantID, a.Audience, a.ToolBindingDigest, registryExecutorID, hex.EncodeToString(leaf[:]), hex.EncodeToString(root[:]))
	}
	register(oldLeaf)

	serverCert, serverRoots := safetyServerCert(t, registryFixtureID)
	guardCA, guardSigner, guardRoots := newTestTransportCA(t)
	guardCert := newTestTLSLeaf(t, guardCA, guardSigner, true, testGuardPeer)
	var reads atomic.Int32
	var mode atomic.Value
	mode.Store("")
	var previous atomic.Value
	previous.Store("")
	registry := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 ||
			len(r.TLS.PeerCertificates[0].URIs) != 1 || r.TLS.PeerCertificates[0].URIs[0].String() != testGuardPeer ||
			r.Method != http.MethodPost || r.URL.Path != executorCredentialPath ||
			r.Header.Get("Cache-Control") != "no-store" || r.Header.Get("Accept-Encoding") != "identity" {
			http.Error(w, "unexpected registry caller", http.StatusForbidden)
			return
		}
		var q executorCredentialRequest
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil || q.SchemaVersion != executorCredentialSchema || !canonicalSHA256(q.Challenge) {
			http.Error(w, "invalid selector", http.StatusBadRequest)
			return
		}
		var active bool
		var revision int64
		var until time.Time
		err := reader.QueryRowContext(r.Context(), "SELECT active, revision, LEAST(expires_at, clock_timestamp()+interval '20 seconds') FROM "+table+
			" WHERE tenant=$1 AND audience=$2 AND binding=$3 AND spiffe=$4 AND leaf=$5 AND root=$6 AND expires_at>clock_timestamp()",
			q.TenantID, q.Audience, q.ToolBindingDigest, q.ExecutorSPIFFEID, q.LeafSHA256, q.TrustRootSHA256).Scan(&active, &revision, &until)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && !active) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		receipt := executorCredentialReceipt{executorCredentialRequest: q, Status: "ACTIVE", Revision: revision, ValidUntil: until.UTC()}
		switch mode.Load().(string) {
		case "wrong_binding":
			receipt.ToolBindingDigest = strings.Repeat("f", 64)
		case "wrong_root":
			receipt.TrustRootSHA256 = strings.Repeat("f", 64)
		case "wrong_leaf":
			receipt.LeafSHA256 = strings.Repeat("f", 64)
		case "wrong_audience":
			receipt.Audience = "other-executor"
		case "expired_receipt":
			receipt.ValidUntil = time.Now().UTC().Add(-time.Second)
		case "oversized_ttl":
			receipt.ValidUntil = time.Now().UTC().Add(time.Minute)
		case "invalid_revision":
			receipt.Revision = 0
		case "inactive_receipt":
			receipt.Status = "REVOKED"
		}
		raw, err := json.Marshal(receipt)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if mode.Load() == "replay" {
			raw = []byte(previous.Load().(string))
		} else if mode.Load() == "duplicate" {
			raw = append([]byte(`{"status":"ACTIVE",`), raw[1:]...)
		} else {
			previous.Store(string(raw))
		}
		_, _ = w.Write(raw)
	}))
	registry.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: guardRoots, Certificates: []tls.Certificate{serverCert},
	}
	registry.StartTLS()
	defer registry.Close()
	client, err := NewExecutorCredentialClient(registry.URL, registryFixtureID, a.TenantID, serverRoots, guardCert)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()

	var liveCalls, ledgerCalls atomic.Int32
	live := liveReviewerExecutorAuthority(func(_ context.Context, _ executorpep.ExecutorCredential, _, _ string, a action.ActionRequest) (issuer.Authorization, error) {
		liveCalls.Add(1)
		return testCurrentAuthorization(a), nil
	})
	ledger := credentialTestLedger(func(ctx context.Context, _, _ string, a action.ActionRequest, current issuer.Authorization) error {
		if !current.MatchesResolvedAction(a, time.Now()) {
			return executorpep.ErrBlocked
		}
		if ledgerCalls.Add(1) == 2 {
			switch mode.Load().(string) {
			case "final_revocation":
				_, err := admin.ExecContext(ctx, "UPDATE "+table+" SET active=false,revision=revision+1 WHERE leaf=$1", hex.EncodeToString(newLeaf[:]))
				return err
			case "final_revision":
				_, err := admin.ExecContext(ctx, "UPDATE "+table+" SET revision=revision+1 WHERE leaf=$1", hex.EncodeToString(newLeaf[:]))
				return err
			}
		}
		return nil
	})
	gate, err := executorpep.NewResolvedGate(executorpep.ResolvedBinding{
		Binding: executorpep.Binding{
			ExecutorSPIFFEID: registryExecutorID, TenantID: a.TenantID, Audience: a.Audience, ClientRoot: executorCA,
		},
		ToolBindingDigest: a.ToolBindingDigest,
	}, ledger, live, client)
	if err != nil {
		t.Fatal(err)
	}
	pepCert, pepRoots := safetyServerCert(t, "spiffe://platform.example/ns/guard/sa/preflight")
	pep := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		err := gate.Check(r.Context(), r.TLS, "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", a)
		switch {
		case err == nil:
			w.WriteHeader(http.StatusNoContent)
		case errors.Is(err, executorpep.ErrBlocked):
			w.WriteHeader(http.StatusForbidden)
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	pep.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: executorRoots, Certificates: []tls.Certificate{pepCert},
	}
	pep.StartTLS()
	defer pep.Close()
	check := func(t *testing.T, cert tls.Certificate, want, wantReads, wantLive, wantLedger int) {
		t.Helper()
		reads.Store(0)
		liveCalls.Store(0)
		ledgerCalls.Store(0)
		httpClient := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
			DisableKeepAlives: true, TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS13, RootCAs: pepRoots, Certificates: []tls.Certificate{cert},
			},
		}}
		defer httpClient.CloseIdleConnections()
		response, err := httpClient.Get(pep.URL)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != want || int(reads.Load()) != wantReads || int(liveCalls.Load()) != wantLive || int(ledgerCalls.Load()) != wantLedger {
			t.Fatalf("status/registry/live/ledger=%d/%d/%d/%d, want %d/%d/%d/%d", response.StatusCode, reads.Load(), liveCalls.Load(), ledgerCalls.Load(), want, wantReads, wantLive, wantLedger)
		}
	}
	t.Run("active", func(t *testing.T) { check(t, oldCert, 204, 3, 2, 2) })
	t.Run("unknown_same_spiffe_leaf", func(t *testing.T) { check(t, newCert, 403, 1, 0, 0) })
	exec("UPDATE "+table+" SET active=false,revision=revision+1 WHERE leaf=$1", hex.EncodeToString(oldLeaf[:]))
	register(newLeaf)
	t.Run("rotated_old_revoked", func(t *testing.T) { check(t, oldCert, 403, 1, 0, 0) })
	t.Run("rotated_new_active", func(t *testing.T) { check(t, newCert, 204, 3, 2, 2) })
	for _, name := range []string{"wrong_binding", "wrong_root", "wrong_leaf", "wrong_audience", "replay", "duplicate", "expired_receipt", "oversized_ttl", "invalid_revision"} {
		t.Run(name, func(t *testing.T) {
			mode.Store(name)
			check(t, newCert, 503, 1, 0, 0)
			mode.Store("")
		})
	}
	t.Run("inactive_receipt", func(t *testing.T) {
		mode.Store("inactive_receipt")
		check(t, newCert, 403, 1, 0, 0)
		mode.Store("")
	})
	t.Run("registry_acl_outage", func(t *testing.T) {
		exec("REVOKE SELECT ON " + table + " FROM " + role)
		check(t, newCert, 503, 1, 0, 0)
		exec("GRANT SELECT ON " + table + " TO " + role)
		check(t, newCert, 204, 3, 2, 2)
	})
	t.Run("final_revision_drift", func(t *testing.T) {
		mode.Store("final_revision")
		check(t, newCert, 403, 3, 2, 2)
		mode.Store("")
	})
	t.Run("final_revocation", func(t *testing.T) {
		mode.Store("final_revocation")
		check(t, newCert, 403, 3, 2, 2)
		mode.Store("")
		check(t, newCert, 403, 1, 0, 0)
	})
	t.Run("wrong_registry_identity", func(t *testing.T) {
		wrong, err := NewExecutorCredentialClient(registry.URL, testACPPeer, a.TenantID, serverRoots, guardCert)
		if err != nil {
			t.Fatal(err)
		}
		defer wrong.CloseIdleConnections()
		scope := executorpep.CredentialScope{
			Credential: executorpep.ExecutorCredential{SPIFFEID: registryExecutorID, LeafSHA256: newLeaf, TrustRootSHA256: root},
			TenantID:   a.TenantID, Audience: a.Audience, ToolBindingDigest: a.ToolBindingDigest,
		}
		before := reads.Load()
		if _, err := wrong.ReadCurrentCredential(ctx, scope); !errors.Is(err, executorpep.ErrUnavailable) || reads.Load() != before {
			t.Fatalf("untrusted registry reached application handler: %v", err)
		}
		scope.TenantID = "other-tenant"
		if _, err := client.ReadCurrentCredential(ctx, scope); !errors.Is(err, executorpep.ErrLiveDenied) || reads.Load() != before {
			t.Fatalf("cross-tenant registry read reached application handler: %v", err)
		}
	})
	if t.Failed() {
		return
	}
	t.Log("GUARD_EXECUTOR_CREDENTIAL_REMOTE_READ_CANDIDATE_PASS mtls=real postgres=real registry=fixture reader=select_only challenge=fresh rotation=verified revoked=denied final_drift=denied acl_outage=denied effect=absent production=false")
}

type credentialTestLedger func(context.Context, string, string, action.ActionRequest, issuer.Authorization) error

func (f credentialTestLedger) InspectResolvedPreEffectAuthority(ctx context.Context, permit, attempt string, a action.ActionRequest, current issuer.Authorization) error {
	return f(ctx, permit, attempt, a, current)
}

func testCurrentAuthorization(a action.ActionRequest) issuer.Authorization {
	hash, _ := action.ActionHash(a)
	attempt := "runtime-attempt-1"
	if a.Capability.ID == action.SandboxOCIStartCapability {
		binding, _ := a.OCIStartBinding()
		attempt = binding.RuntimeAttemptID
	}
	return issuer.Authorization{
		TenantID: a.TenantID, RunID: a.RunID, RuntimeAttemptID: attempt, TurnID: "turn-1",
		ApprovalRef: "approval-1", RiskRevision: "risk-1", DecisionID: a.DecisionID, PlanID: a.PlanID,
		PlanHash: a.PlanHash, StepID: a.StepID, CapabilityID: a.Capability.ID, CapabilityVersion: a.Capability.Version,
		CapabilityContractSHA256: a.Capability.ContractSHA256, ActionHash: hash, ToolBindingDigest: a.ToolBindingDigest,
		PolicyVersion: a.PolicyVersion, Audience: a.Audience, ValidUntil: time.Now().Add(time.Minute),
	}
}
