package admission

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"strconv"
	"time"

	"github.com/avaargsh/EngageGuard/internal/acceptance/postgres"
	"github.com/avaargsh/EngageGuard/internal/action"
	"github.com/avaargsh/EngageGuard/internal/approval"
)

// LocalReferenceListener is an explicitly provisioned local development
// listener. Each incoming identity has its own trust root and authorization.
type LocalReferenceListener struct {
	Address      string
	ServerSPIFFE string
	Certificate  tls.Certificate
	ClientCA     *x509.Certificate
}

type LocalReferenceFrontendConfig struct {
	Tenant, TrustDomain, RuntimeSPIFFE, ACPReviewerSPIFFE string
	RuntimePrincipal                                      Principal
	ReviewerSPIFFE, ReviewerActor                         string
	Writer                                                *postgres.OriginalIdentityCandidateWriter
	Reader                                                *postgres.OriginalIdentityCandidateReader
	ApprovalWriter                                        *approval.Postgres
	Verifier                                              *ComposedRunVerifier
	ReviewerAccess                                        *ACPReviewerClient
	Admission, ReviewEvidence, Approval                   LocalReferenceListener
}

// LocalReferenceFrontend deliberately assembles the existing three authority
// surfaces; it does not issue or claim a Permit, execute a tool, or implement
// an identity or policy registry. No listener is activated by default.
type LocalReferenceFrontend struct {
	Admission, ReviewEvidence, Approval *http.Server
	source                              *originalIdentityReviewActionSource
	reviewStore                         *approval.Postgres
	tenant                              string
	runtimeSPIFFE, trustDomain          string
	runtimeCA, evidenceCA, approvalCA   *x509.Certificate
	executionAttached                   bool
}

var ErrLocalReferenceConfiguration = errors.New("invalid isolated local Guard reference configuration")

// Reject unsupported reference inputs before they can acquire an admission
// record. The full live verifier remains the only authority for the allowed
// fixed read; this is a scope limit, never an authorization substitute.
type localReferenceRunVerifier struct{ actual *ComposedRunVerifier }

func (v localReferenceRunVerifier) VerifySubmission(ctx context.Context, p Principal, s action.ActionSubmission) error {
	if v.actual == nil || s.Capability.ID != "sre.metrics.read" || s.Capability.Version != "1.0.0" || s.ResourceRef != "payments" || !bytes.Equal(s.Arguments, []byte("{}")) {
		return ErrForbidden
	}
	return v.actual.VerifySubmission(ctx, p, s)
}

func localReferenceAddress(addr string) bool {
	host, port, err := net.SplitHostPort(addr)
	n, nerr := strconv.Atoi(port)
	return err == nil && nerr == nil && host == "127.0.0.1" && strconv.Itoa(n) == port && n > 0 && n <= 65535
}

func (l LocalReferenceListener) roots() (*x509.CertPool, error) {
	if !localReferenceAddress(l.Address) || l.ClientCA == nil || !l.ClientCA.IsCA ||
		l.ClientCA.KeyUsage&x509.KeyUsageCertSign == 0 || len(l.Certificate.Certificate) == 0 {
		return nil, ErrLocalReferenceConfiguration
	}
	leaf, err := x509.ParseCertificate(l.Certificate.Certificate[0])
	if err != nil || len(leaf.URIs) != 1 || leaf.URIs[0].String() != l.ServerSPIFFE ||
		leaf.VerifyHostname("127.0.0.1") != nil {
		return nil, ErrLocalReferenceConfiguration
	}
	roots := x509.NewCertPool()
	roots.AddCert(l.ClientCA)
	return roots, nil
}

func NewLocalReferenceFrontend(cfg LocalReferenceFrontendConfig) (*LocalReferenceFrontend, error) {
	if !validIdentity(cfg.Tenant) || cfg.RuntimePrincipal.TenantID != cfg.Tenant ||
		cfg.RuntimePrincipal.ServiceID != "agent-runtime" || !validIdentity(cfg.ReviewerActor) ||
		cfg.Writer == nil || cfg.Reader == nil || cfg.ApprovalWriter == nil ||
		cfg.Verifier == nil || cfg.ReviewerAccess == nil ||
		cfg.Admission.Address == cfg.ReviewEvidence.Address || cfg.Admission.Address == cfg.Approval.Address ||
		cfg.ReviewEvidence.Address == cfg.Approval.Address {
		return nil, ErrLocalReferenceConfiguration
	}
	roots := make([]*x509.CertPool, 0, 3)
	seenCA := map[string]bool{}
	seenPeer := map[string]bool{}
	for _, l := range []LocalReferenceListener{cfg.Admission, cfg.ReviewEvidence, cfg.Approval} {
		r, err := l.roots()
		if err != nil || seenCA[string(l.ClientCA.Raw)] || seenPeer[l.ServerSPIFFE] {
			return nil, ErrLocalReferenceConfiguration
		}
		if _, err := validateRuntimeSPIFFE(l.ServerSPIFFE, cfg.TrustDomain); err != nil {
			return nil, ErrLocalReferenceConfiguration
		}
		seenCA[string(l.ClientCA.Raw)] = true
		seenPeer[l.ServerSPIFFE] = true
		roots = append(roots, r)
	}
	runtimeResolver, err := NewSPIFFEMTLSResolver(cfg.TrustDomain, map[string]Principal{cfg.RuntimeSPIFFE: cfg.RuntimePrincipal}, cfg.Admission.ClientCA)
	if err != nil {
		return nil, err
	}
	source, err := newOriginalIdentityReviewActionSource(cfg.Reader, runtimeResolver, cfg.Verifier)
	if err != nil {
		return nil, err
	}
	admit, err := NewMTLSHTTPServer(cfg.Admission.Address, newBoundAdmissionCandidateHandler(runtimeResolver, localReferenceRunVerifier{actual: cfg.Verifier}, cfg.Writer), cfg.Admission.Certificate, roots[0])
	if err != nil {
		return nil, err
	}
	evidenceResolver, err := NewReviewerActionEvidenceResolver(source, source)
	if err != nil {
		return nil, err
	}
	evidenceHandler, err := NewReviewerActionEvidenceHandler(evidenceResolver, cfg.ACPReviewerSPIFFE, cfg.Tenant)
	if err != nil {
		return nil, err
	}
	evidence, err := NewReviewerActionEvidenceMTLSServer(cfg.ReviewEvidence.Address, evidenceHandler, cfg.ReviewEvidence.Certificate, roots[1])
	if err != nil {
		return nil, err
	}
	reviewer, err := approval.NewMTLSReviewIdentity(cfg.TrustDomain, map[string]approval.Principal{cfg.ReviewerSPIFFE: {TenantID: cfg.Tenant, ActorID: cfg.ReviewerActor}}, cfg.Approval.ClientCA)
	if err != nil {
		return nil, err
	}
	reviewAuthority, err := NewComposedReviewAuthority(source, source, cfg.ReviewerAccess)
	if err != nil {
		return nil, err
	}
	reviewHandler, err := reviewer.Handler(reviewAuthority, cfg.ApprovalWriter)
	if err != nil {
		return nil, err
	}
	review, err := newVerifiedGuardMTLSHTTPServer(cfg.Approval.Address, reviewHandler, cfg.Approval.Certificate, roots[2])
	if err != nil {
		return nil, err
	}
	return &LocalReferenceFrontend{Admission: admit, ReviewEvidence: evidence, Approval: review, source: source, reviewStore: cfg.ApprovalWriter, tenant: cfg.Tenant, runtimeSPIFFE: cfg.RuntimeSPIFFE, trustDomain: cfg.TrustDomain, runtimeCA: cfg.Admission.ClientCA, evidenceCA: cfg.ReviewEvidence.ClientCA, approvalCA: cfg.Approval.ClientCA}, nil
}

// PrepareMetricsReview creates a pending record only, by explicit local
// operator action with an already accepted operation and pinned action hash.
// The reviewer still needs current independent ACP authorization to decide.
func (f *LocalReferenceFrontend) PrepareMetricsReview(ctx context.Context, operation, expectedHash, approvalID string, expires time.Time) (approval.Record, error) {
	var empty approval.Record
	now := time.Now().UTC()
	if f == nil || f.source == nil || f.reviewStore == nil || ctx == nil || ctx.Err() != nil ||
		!boundReceiptOperationPattern.MatchString(operation) || !reviewerEvidenceSHA256.MatchString(expectedHash) ||
		!validIdentity(approvalID) || !expires.Equal(expires.Truncate(time.Microsecond)) ||
		!expires.After(now) || expires.After(now.Add(3*time.Minute)) {
		return empty, ErrLocalReferenceConfiguration
	}
	accepted, err := f.source.ReadAcceptedSubmission(ctx, f.tenant, operation)
	if err != nil {
		return empty, ErrForbidden
	}
	resolved, err := f.source.ResolveReviewAction(ctx, accepted)
	if err != nil {
		return empty, err
	}
	hash, err := action.ActionHash(resolved)
	if err != nil || hash != expectedHash || resolved.TenantID != f.tenant || resolved.OperationID != operation ||
		resolved.Capability.ID != "sre.metrics.read" || resolved.Capability.Version != "1.0.0" ||
		resolved.ResourceRef != "payments" || !bytes.Equal(resolved.Arguments, []byte("{}")) {
		return empty, ErrForbidden
	}
	if ctx.Err() != nil || !expires.After(time.Now()) {
		return empty, ErrForbidden
	}
	record, err := f.reviewStore.Create(ctx, approval.Binding{TenantID: f.tenant, OperationID: operation, ActionHash: hash, PolicyVersion: resolved.PolicyVersion}, approvalID, resolved.SubjectID, expires)
	if err != nil {
		return empty, err
	}
	// Repeating an identical preparation can return its original pending
	// record, but a paid/approved or revoked history is not a new pending
	// authorization and cannot be presented as one.
	if record.Status != approval.Pending || record.Revision != 1 || record.RevocationID != "" {
		return empty, ErrForbidden
	}
	return record, nil
}
