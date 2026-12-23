package admission

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/avaargsh/EngageGuard/internal/acceptance/postgres"
	"github.com/avaargsh/EngageGuard/internal/approval"
	"github.com/avaargsh/EngageGuard/internal/executorpep"
	"github.com/avaargsh/EngageGuard/internal/issuer"
	"github.com/avaargsh/EngageGuard/internal/provider"
)

const LocalMetricsExecutePath = "/internal/v1/local-metrics:execute"
const LocalMetricsReconcilePath = "/internal/v1/local-metrics:reconcile"

var ErrLocalReferenceExecution = errors.New("isolated Guard read denied or uncertain")

// LocalMetricsOperator composes a single explicitly pinned read with the
// existing independent approval, risk, issuance and claim stores. It cannot
// authorize another action or create a reviewer grant.
type LocalMetricsOperator struct {
	source    *localMetricsIssueSource
	authority *issuer.ReviewBoundAuthority
	issuer    *issuer.Service
	claimer   *postgres.Store
}

func (f *LocalReferenceFrontend) NewLocalMetricsOperator(pin LocalMetricsPin, approvals *approval.Postgres, risk *issuer.MTLSCurrentRiskReader, issueStore, claimStore *postgres.Store, issuerID string) (*LocalMetricsOperator, error) {
	source, err := f.metricsSource(pin)
	if err != nil {
		return nil, err
	}
	if approvals == nil || risk == nil || issueStore == nil || claimStore == nil || issueStore == claimStore {
		return nil, ErrLocalReferenceConfiguration
	}
	auth, err := issuer.NewReviewBoundAuthority(source, approvals, risk, time.Now)
	if err != nil {
		return nil, err
	}
	ledger, err := postgres.NewPermitIssuerLedger(issueStore)
	if err != nil {
		return nil, err
	}
	service, err := issuer.New(issuer.Config{IssuerIdentity: issuerID, MaxTTL: 3 * time.Minute, Now: time.Now}, auth, ledger)
	if err != nil {
		return nil, err
	}
	return &LocalMetricsOperator{source: source, authority: auth, issuer: service, claimer: claimStore}, nil
}

// Claim is an explicit operator action. It issues and claims one exact
// already approved read; it creates no provider side effect. An ambiguous
// claim is never retried as new work by this command.
func (o *LocalMetricsOperator) Claim(ctx context.Context) (provider.Attempt, error) {
	var zero provider.Attempt
	if o == nil || o.source == nil || o.issuer == nil || o.claimer == nil {
		return zero, ErrLocalReferenceExecution
	}
	resolved, err := o.source.resolve(ctx)
	if err != nil {
		return zero, err
	}
	permit, err := o.issuer.Issue(ctx, resolved)
	if err != nil {
		return zero, err
	}
	intent, err := o.claimer.ClaimResolvedActionIntent(ctx, permit.PermitID, resolved)
	if err != nil {
		return zero, err
	}
	a := provider.Attempt{ProviderID: provider.LocalMetricsProvider, TenantID: resolved.TenantID, OperationID: resolved.OperationID, PermitID: permit.PermitID, AttemptID: intent.AttemptID, ActionHash: o.source.pin.ActionHash}
	a.IdempotencyKey = provider.ExpectedIdempotencyKey(a)
	if provider.ValidateAttempt(a) != nil {
		return zero, ErrLocalReferenceExecution
	}
	return a, nil
}

type LocalKnownReadExecutionConfig struct {
	Attempt                       provider.Attempt
	PrometheusOrigin, ReceiptPath string
	ProviderPublicKey             ed25519.PublicKey
	ProviderSigningKey            ed25519.PrivateKey
	ResultStore                   *postgres.Store
	ResultRole, ResultCatalogPin  string
	PreflightStore                *postgres.Store
	CredentialRegistry            *ExecutorCredentialClient
	ExecutorSPIFFE                string
	Executor                      LocalReferenceListener
}

type LocalKnownReadExecution struct {
	Server *http.Server
}

func (f *LocalReferenceFrontend) AttachLocalKnownRead(ctx context.Context, o *LocalMetricsOperator, cfg LocalKnownReadExecutionConfig) (*LocalKnownReadExecution, error) {
	if f == nil || f.Admission == nil || f.ReviewEvidence == nil || f.Approval == nil || f.executionAttached || o == nil || o.authority == nil || o.source == nil || o.source.source != f.source || f.runtimeCA == nil || f.evidenceCA == nil || f.approvalCA == nil || cfg.PreflightStore == nil ||
		cfg.ResultStore == nil || cfg.CredentialRegistry == nil || cfg.Executor.Address == f.Admission.Addr || cfg.Executor.Address == f.ReviewEvidence.Addr || cfg.Executor.Address == f.Approval.Addr ||
		len(cfg.ProviderSigningKey) != ed25519.PrivateKeySize || len(cfg.ProviderPublicKey) != ed25519.PublicKeySize ||
		!bytes.Equal(cfg.ProviderSigningKey.Public().(ed25519.PublicKey), cfg.ProviderPublicKey) ||
		provider.ValidateAttempt(cfg.Attempt) != nil || cfg.Attempt.TenantID != o.source.pin.Tenant || cfg.Attempt.OperationID != o.source.pin.Operation || cfg.Attempt.ActionHash != o.source.pin.ActionHash ||
		cfg.Executor.ClientCA == nil || bytes.Equal(cfg.Executor.ClientCA.Raw, f.runtimeCA.Raw) || bytes.Equal(cfg.Executor.ClientCA.Raw, f.evidenceCA.Raw) || bytes.Equal(cfg.Executor.ClientCA.Raw, f.approvalCA.Raw) {
		return nil, ErrLocalReferenceConfiguration
	}
	resolved, err := o.source.resolve(ctx)
	if err != nil {
		return nil, err
	}
	// Pin the provider verification independently of the process signing key.
	scope := provider.LocalMetricsScope{Attempt: cfg.Attempt, Origin: cfg.PrometheusOrigin}
	verifier, err := provider.NewLocalMetricsReceiptVerifier(scope, cfg.ProviderPublicKey)
	if err != nil {
		return nil, err
	}
	store, err := postgres.NewKnownReadResultStore(cfg.ResultStore, cfg.ResultRole, cfg.ResultCatalogPin, verifier)
	if err != nil {
		return nil, err
	}
	preflight, err := postgres.NewApprovalBoundPreEffectLedger(cfg.PreflightStore)
	if err != nil {
		return nil, err
	}
	live, err := executorpep.NewIssuerLiveAuthority(o.authority)
	if err != nil {
		return nil, err
	}
	gate, err := executorpep.NewResolvedGate(executorpep.ResolvedBinding{Binding: executorpep.Binding{ExecutorSPIFFEID: cfg.ExecutorSPIFFE, TenantID: resolved.TenantID, Audience: resolved.Audience, ClientRoot: cfg.Executor.ClientCA}, ToolBindingDigest: resolved.ToolBindingDigest}, preflight, live, cfg.CredentialRegistry)
	if err != nil {
		return nil, err
	}
	if _, err := validateRuntimeSPIFFE(cfg.Executor.ServerSPIFFE, f.trustDomain); err != nil {
		return nil, ErrLocalReferenceConfiguration
	}
	roots, err := cfg.Executor.roots()
	if err != nil {
		return nil, err
	}
	result := NewLocalKnownReadResultHandler(f.runtimeSPIFFE, f.runtimeCA, cfg.Attempt, resolved, store, verifier, o.authority)
	sign := bytes.Clone(cfg.ProviderSigningKey)
	var mu sync.Mutex
	inspector := provider.LocalMetricsReceiptInspector{Path: cfg.ReceiptPath}
	// No request body or selector influences the operation, query or scope.
	// Reconcile only a previously signed local receipt; never re-issue the
	// provider read on a missing/partial receipt or ambiguous response.
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method != http.MethodPost || (r.URL.Path != LocalMetricsExecutePath && r.URL.Path != LocalMetricsReconcilePath) ||
			r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("Authorization")) != 0 ||
			len(r.Header.Values("X-Tenant-ID")) != 0 || len(r.Header.Values("Content-Encoding")) != 0 {
			http.Error(w, "local read denied", http.StatusForbidden)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 1))
		if err != nil || len(body) != 0 {
			http.Error(w, "local read body not allowed", http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		callCtx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
		defer cancel()
		if r.URL.Path == LocalMetricsExecutePath {
			if err := provider.ExecuteLocalMetricsReadOnce(callCtx, scope, cfg.ReceiptPath, sign, gate, r.TLS, resolved); err != nil {
				http.Error(w, "local read denied or uncertain", http.StatusConflict)
				return
			}
		} else if err := gate.Check(callCtx, r.TLS, cfg.Attempt.PermitID, cfg.Attempt.AttemptID, resolved); err != nil {
			http.Error(w, "local read reconciliation denied", http.StatusForbidden)
			return
		}
		if _, err := store.Complete(callCtx, cfg.Attempt, inspector); err != nil {
			http.Error(w, "local read commit uncertain", http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	server, err := newVerifiedGuardMTLSHTTPServer(cfg.Executor.Address, handler, cfg.Executor.Certificate, roots)
	if err != nil {
		return nil, err
	}
	// Only this fixed local executor may need two complete independent
	// pre-effect authorization reads. Authorization TTLs stay unchanged.
	server.WriteTimeout = 45 * time.Second
	next := f.Admission.Handler
	f.Admission.Handler = requireVerifiedClientTLS(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == LocalKnownReadResultPath+cfg.Attempt.OperationID {
			result.ServeHTTP(w, r)
			return
		}
		next.ServeHTTP(w, r)
	}))
	f.executionAttached = true
	return &LocalKnownReadExecution{Server: server}, nil
}
