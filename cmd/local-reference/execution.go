package main

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/avaargsh/EngageGuard/internal/acceptance/postgres"
	"github.com/avaargsh/EngageGuard/internal/admission"
	"github.com/avaargsh/EngageGuard/internal/approval"
	"github.com/avaargsh/EngageGuard/internal/issuer"
	"github.com/avaargsh/EngageGuard/internal/provider"
)

type localSession struct {
	front          *admission.LocalReferenceFrontend
	database       localDBIdentity
	approvalReader *approval.Postgres
}

// Omitted metrics configuration leaves protected effects unavailable. The
// claim command requires an explicit exact pin and intentionally cannot
// invoke the executor. The serve command requires the already claimed
// Permit and Attempt; no request or signal can select another.
type metricsConfig struct {
	Pin                    admission.LocalMetricsPin `json:"pin"`
	Issuer                 roleConfig                `json:"issuer"`
	Claimer                roleConfig                `json:"claimer"`
	Preflight              roleConfig                `json:"preflight"`
	Result                 roleConfig                `json:"result"`
	IssuerSPIFFE           string                    `json:"issuer_spiffe"`
	Risk                   endpointConfig            `json:"risk"`
	CredentialRegistry     endpointConfig            `json:"credential_registry"`
	ResultCatalogPin       string                    `json:"result_catalog_pin"`
	PermitID               string                    `json:"permit_id,omitempty"`
	AttemptID              string                    `json:"attempt_id,omitempty"`
	PrometheusOrigin       string                    `json:"prometheus_origin"`
	ReceiptPath            string                    `json:"receipt_path"`
	ProviderPublicKeyFile  string                    `json:"provider_public_key_file"`
	ProviderSigningKeyFile string                    `json:"provider_signing_key_file"`
	ExecutorSPIFFE         string                    `json:"executor_spiffe"`
	Executor               listenerConfig            `json:"executor"`
}

func (s *localSession) open(ctx context.Context, r roleConfig, prefix string) (*sql.DB, error) {
	db, id, err := r.open(ctx, prefix)
	if err != nil {
		return nil, err
	}
	if id != s.database {
		_ = db.Close()
		return nil, errConfig
	}
	return db, nil
}

func (s *localSession) operator(ctx context.Context, m *metricsConfig) (*admission.LocalMetricsOperator, func(), error) {
	if s == nil || s.front == nil || m == nil {
		return nil, nil, errConfig
	}
	var closeFns []func()
	closeAll := func() {
		for i := len(closeFns) - 1; i >= 0; i-- {
			closeFns[i]()
		}
	}
	ok := false
	defer func() {
		if !ok {
			closeAll()
		}
	}()
	i, err := s.open(ctx, m.Issuer, "guard_metrics_issuer_")
	if err != nil {
		return nil, nil, err
	}
	closeFns = append(closeFns, func() { _ = i.Close() })
	c, err := s.open(ctx, m.Claimer, "guard_metrics_claimer_")
	if err != nil {
		return nil, nil, err
	}
	closeFns = append(closeFns, func() { _ = c.Close() })
	if err := postgres.VerifyPermitRoleSeparation(ctx, i, "guard_bound", m.Issuer.Role, m.Claimer.Role); err != nil {
		return nil, nil, errConfig
	}
	issue, err := postgres.NewWithTrustedSchema(i, "guard_bound")
	if err != nil {
		return nil, nil, errConfig
	}
	claim, err := postgres.NewWithTrustedSchema(c, "guard_bound")
	if err != nil {
		return nil, nil, errConfig
	}
	cert, roots, err := m.Risk.load()
	if err != nil {
		return nil, nil, err
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil || len(leaf.URIs) != 1 {
		return nil, nil, errConfig
	}
	risk, err := issuer.NewMTLSCurrentRiskReader(issuer.RiskReaderConfig{Origin: m.Risk.Origin, ExpectedServerSPIFFE: m.Risk.Peer, ExpectedClientSPIFFE: leaf.URIs[0].String(), TenantID: m.Pin.Tenant, Roots: roots, Credential: cert})
	if err != nil {
		return nil, nil, errConfig
	}
	closeFns = append(closeFns, risk.CloseIdleConnections)
	operator, err := s.front.NewLocalMetricsOperator(m.Pin, s.approvalReader, risk, issue, claim, m.IssuerSPIFFE)
	if err != nil {
		return nil, nil, errConfig
	}
	ok = true
	return operator, closeAll, nil
}

func readKey(path string, n int) ([]byte, error) {
	raw, err := privateBytes(path, 1024)
	if err != nil {
		return nil, err
	}
	defer clear(raw)
	data, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSuffix(string(raw), "\n"))
	if err != nil || len(data) != n {
		return nil, errConfig
	}
	return data, nil
}
func validReceiptPath(path string) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false
	}
	p, err := os.Lstat(filepath.Dir(path))
	if err != nil || !p.IsDir() || p.Mode().Perm()&0077 != 0 {
		return false
	}
	ps, ok := p.Sys().(*syscall.Stat_t)
	if !ok || ps.Uid != uint32(os.Geteuid()) {
		return false
	}
	f, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return true
	}
	if err != nil || !f.Mode().IsRegular() || f.Mode().Perm()&0077 != 0 {
		return false
	}
	fs, ok := f.Sys().(*syscall.Stat_t)
	return ok && fs.Uid == uint32(os.Geteuid())
}

func (s *localSession) executor(ctx context.Context, m *metricsConfig, operator *admission.LocalMetricsOperator) (*admission.LocalKnownReadExecution, func(), error) {
	if m == nil || operator == nil || m.PermitID == "" || m.AttemptID == "" || m.ProviderPublicKeyFile == m.ProviderSigningKeyFile ||
		!validReceiptPath(m.ReceiptPath) {
		return nil, nil, errConfig
	}
	var closeFns []func()
	closeAll := func() {
		for i := len(closeFns) - 1; i >= 0; i-- {
			closeFns[i]()
		}
	}
	ok := false
	defer func() {
		if !ok {
			closeAll()
		}
	}()
	p, err := s.open(ctx, m.Preflight, "guard_metrics_preflight_")
	if err != nil {
		return nil, nil, err
	}
	closeFns = append(closeFns, func() { _ = p.Close() })
	r, err := s.open(ctx, m.Result, "guard_metrics_result_")
	if err != nil {
		return nil, nil, err
	}
	closeFns = append(closeFns, func() { _ = r.Close() })
	preflight, err := postgres.NewWithTrustedSchema(p, "guard_bound")
	if err != nil {
		return nil, nil, errConfig
	}
	result, err := postgres.NewWithTrustedSchema(r, "guard_bound")
	if err != nil {
		return nil, nil, errConfig
	}
	cert, roots, err := m.CredentialRegistry.load()
	if err != nil {
		return nil, nil, err
	}
	credentials, err := admission.NewExecutorCredentialClient(m.CredentialRegistry.Origin, m.CredentialRegistry.Peer, m.Pin.Tenant, roots, cert)
	if err != nil {
		return nil, nil, errConfig
	}
	closeFns = append(closeFns, credentials.CloseIdleConnections)
	listener, err := m.Executor.load()
	if err != nil {
		return nil, nil, err
	}
	pub, err := readKey(m.ProviderPublicKeyFile, ed25519.PublicKeySize)
	if err != nil {
		return nil, nil, err
	}
	key, err := readKey(m.ProviderSigningKeyFile, ed25519.PrivateKeySize)
	if err != nil {
		return nil, nil, err
	}
	defer clear(key)
	a := provider.Attempt{ProviderID: provider.LocalMetricsProvider, TenantID: m.Pin.Tenant, OperationID: m.Pin.Operation, PermitID: m.PermitID, AttemptID: m.AttemptID, ActionHash: m.Pin.ActionHash}
	a.IdempotencyKey = provider.ExpectedIdempotencyKey(a)
	exec, err := s.front.AttachLocalKnownRead(ctx, operator, admission.LocalKnownReadExecutionConfig{
		Attempt: a, PrometheusOrigin: m.PrometheusOrigin, ReceiptPath: m.ReceiptPath,
		ProviderPublicKey: ed25519.PublicKey(pub), ProviderSigningKey: ed25519.PrivateKey(key),
		ResultStore: result, ResultRole: m.Result.Role, ResultCatalogPin: m.ResultCatalogPin, PreflightStore: preflight,
		CredentialRegistry: credentials, ExecutorSPIFFE: m.ExecutorSPIFFE, Executor: listener,
	})
	if err != nil {
		return nil, nil, errConfig
	}
	ok = true
	return exec, closeAll, nil
}
