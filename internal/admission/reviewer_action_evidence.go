package admission

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"time"

	"github.com/avaargsh/EngageGuard/internal/acceptance/postgres"
	"github.com/avaargsh/EngageGuard/internal/action"
	"github.com/avaargsh/EngageGuard/internal/approval"
)

const (
	ReviewerActionEvidenceSchema  = "guard.reviewer-action-evidence.v1"
	ReviewerActionEvidencePath    = "/internal/v1/reviewer-action-evidence:verify"
	maxReviewerActionEvidenceBody = 8 * 1024
	reviewerActionEvidenceTTL     = 45 * time.Second
)

var (
	ErrReviewerActionEvidenceDenied      = errors.New("reviewer action evidence denied")
	ErrReviewerActionEvidenceUnavailable = errors.New("reviewer action evidence authority unavailable")

	reviewerEvidenceUUID      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	reviewerEvidenceChallenge = regexp.MustCompile(`^[0-9a-f]{32}$`)
	reviewerEvidenceSHA256    = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type ReviewerActionEvidenceIntent struct {
	TenantID       string    `json:"tenant_id"`
	ProjectID      string    `json:"project_id"`
	PrincipalID    string    `json:"principal_id"`
	ClientID       string    `json:"client_id"`
	OperationID    string    `json:"operation_id"`
	ActionHash     string    `json:"action_hash"`
	Permission     string    `json:"permission"`
	PolicyRevision string    `json:"policy_revision"`
	Command        string    `json:"command"`
	ExpiresAt      time.Time `json:"expires_at"`
}

type ReviewerActionEvidenceRequest struct {
	SchemaVersion   string                       `json:"schema_version"`
	RequestID       string                       `json:"request_id"`
	Challenge       string                       `json:"challenge"`
	IssuerPrincipal string                       `json:"issuer_principal"`
	Intent          ReviewerActionEvidenceIntent `json:"intent"`
}

type ReviewerActionEvidenceReceipt struct {
	Request      ReviewerActionEvidenceRequest `json:"request"`
	SourceDigest string                        `json:"source_digest"`
	ExpiresAt    time.Time                     `json:"expires_at"`
	Status       string                        `json:"status"`
}

type ReviewerActionEvidenceResolver struct {
	accepted AcceptedReviewSource
	resolved ReviewActionSource
	now      func() time.Time
}

func NewReviewerActionEvidenceResolver(accepted AcceptedReviewSource, resolved ReviewActionSource) (*ReviewerActionEvidenceResolver, error) {
	if nilAuthority(accepted) || nilAuthority(resolved) {
		return nil, ErrReviewerActionEvidenceUnavailable
	}
	return &ReviewerActionEvidenceResolver{accepted: accepted, resolved: resolved, now: time.Now}, nil
}

func validReviewerActionEvidenceRequest(q ReviewerActionEvidenceRequest, now time.Time) bool {
	i := q.Intent
	if q.SchemaVersion != ReviewerActionEvidenceSchema ||
		!reviewerEvidenceUUID.MatchString(q.RequestID) ||
		!reviewerEvidenceChallenge.MatchString(q.Challenge) ||
		!validIdentity(q.IssuerPrincipal) ||
		!validIdentity(i.TenantID) || !validIdentity(i.ProjectID) ||
		!validIdentity(i.PrincipalID) || !validIdentity(i.ClientID) ||
		!reviewerEvidenceUUID.MatchString(i.OperationID) ||
		!reviewerEvidenceSHA256.MatchString(i.ActionHash) ||
		!validIdentity(i.PolicyRevision) ||
		i.IssuerPrincipalEqualsRecipient(q.IssuerPrincipal) {
		return false
	}
	switch i.Permission {
	case string(approval.QueryPermission), string(approval.DecidePermission), string(approval.RevokePermission):
	default:
		return false
	}
	switch i.Command {
	case "issue":
		_, offset := i.ExpiresAt.Zone()
		return offset == 0 && i.ExpiresAt.After(now)
	case "revoke":
		return i.ExpiresAt.IsZero()
	default:
		return false
	}
}

// IssuerPrincipalEqualsRecipient is intentionally a method on the wire intent
// only to keep the validation rule adjacent to the exact request fields.
func (i ReviewerActionEvidenceIntent) IssuerPrincipalEqualsRecipient(issuer string) bool {
	return issuer == i.PrincipalID
}

func (r *ReviewerActionEvidenceResolver) ResolveReviewerActionEvidence(ctx context.Context, request ReviewerActionEvidenceRequest) (ReviewerActionEvidenceReceipt, error) {
	var zero ReviewerActionEvidenceReceipt
	if r == nil || ctx == nil || ctx.Err() != nil ||
		nilAuthority(r.accepted) || nilAuthority(r.resolved) || r.now == nil {
		return zero, ErrReviewerActionEvidenceUnavailable
	}
	now := r.now().UTC()
	if now.IsZero() {
		return zero, ErrReviewerActionEvidenceUnavailable
	}
	if !validReviewerActionEvidenceRequest(request, now) {
		return zero, ErrReviewerActionEvidenceDenied
	}
	request.Intent.ExpiresAt = request.Intent.ExpiresAt.UTC()

	source, submission, err := r.readAccepted(ctx, request.Intent.TenantID, request.Intent.OperationID)
	if err != nil {
		return zero, err
	}
	firstHash, err := r.resolveAction(ctx, source, submission, request.Intent)
	if err != nil {
		return zero, err
	}

	// Re-read the durable accepted bytes and independently re-resolve the
	// current ActionRequest. A cached first result is never a second authority.
	fresh, freshSubmission, err := r.readAccepted(ctx, request.Intent.TenantID, request.Intent.OperationID)
	if err != nil {
		return zero, err
	}
	if fresh.Operation.SubmissionDigest != source.Operation.SubmissionDigest ||
		fresh.Operation.Status != source.Operation.Status ||
		!bytes.Equal(fresh.Raw, source.Raw) {
		return zero, ErrReviewerActionEvidenceDenied
	}
	secondHash, err := r.resolveAction(ctx, fresh, freshSubmission, request.Intent)
	if err != nil {
		return zero, err
	}
	if ctx.Err() != nil {
		return zero, ErrReviewerActionEvidenceUnavailable
	}
	if firstHash != secondHash {
		return zero, ErrReviewerActionEvidenceDenied
	}

	binding := struct {
		Request          ReviewerActionEvidenceRequest `json:"request"`
		SubmissionDigest string                        `json:"submission_digest"`
		ActionHash       string                        `json:"action_hash"`
	}{
		Request: request, SubmissionDigest: source.Operation.SubmissionDigest, ActionHash: secondHash,
	}
	raw, err := json.Marshal(binding)
	if err != nil {
		return zero, ErrReviewerActionEvidenceUnavailable
	}
	preimage := append([]byte("guard/reviewer-action-evidence/v1\x00"), raw...)
	digest := sha256.Sum256(preimage)
	postflight := r.now().UTC()
	if ctx.Err() != nil || postflight.Before(now) {
		return zero, ErrReviewerActionEvidenceUnavailable
	}
	if !validReviewerActionEvidenceRequest(request, postflight) {
		return zero, ErrReviewerActionEvidenceDenied
	}
	expiresAt := postflight.Add(reviewerActionEvidenceTTL)
	// A verified issue receipt cannot outlive the intent it attests.
	if request.Intent.Command == "issue" && request.Intent.ExpiresAt.Before(expiresAt) {
		expiresAt = request.Intent.ExpiresAt
	}
	final := r.now().UTC()
	if ctx.Err() != nil || final.Before(postflight) {
		return zero, ErrReviewerActionEvidenceUnavailable
	}
	if !validReviewerActionEvidenceRequest(request, final) {
		return zero, ErrReviewerActionEvidenceDenied
	}
	if !expiresAt.After(final) {
		return zero, ErrReviewerActionEvidenceUnavailable
	}
	return ReviewerActionEvidenceReceipt{
		Request: request, SourceDigest: hex.EncodeToString(digest[:]),
		ExpiresAt: expiresAt, Status: "VERIFIED",
	}, nil
}

func (r *ReviewerActionEvidenceResolver) readAccepted(ctx context.Context, tenant, operation string) (postgres.AcceptedSubmission, action.ActionSubmission, error) {
	var zeroSource postgres.AcceptedSubmission
	var zeroSubmission action.ActionSubmission
	source, err := r.accepted.ReadAcceptedSubmission(ctx, tenant, operation)
	if errors.Is(err, postgres.ErrSnapshotMissing) {
		return zeroSource, zeroSubmission, ErrReviewerActionEvidenceDenied
	}
	if err != nil || ctx.Err() != nil {
		return zeroSource, zeroSubmission, ErrReviewerActionEvidenceUnavailable
	}
	digest, err := action.SubmissionDigest(source.Raw)
	if err != nil || source.Operation.TenantID != tenant ||
		source.Operation.OperationID != operation || source.Operation.Status != "ACCEPTED" ||
		source.Operation.SubmissionDigest != digest {
		return zeroSource, zeroSubmission, ErrReviewerActionEvidenceDenied
	}
	submission, err := action.ParseActionSubmission(source.Raw)
	if err != nil || ctx.Err() != nil {
		return zeroSource, zeroSubmission, ErrReviewerActionEvidenceDenied
	}
	return source, submission, nil
}

func (r *ReviewerActionEvidenceResolver) resolveAction(ctx context.Context, source postgres.AcceptedSubmission, submission action.ActionSubmission, intent ReviewerActionEvidenceIntent) (string, error) {
	var zero string
	copySource := source
	copySource.Raw = append([]byte(nil), source.Raw...)
	resolved, err := r.resolved.ResolveReviewAction(ctx, copySource)
	if errors.Is(err, approval.ErrForbidden) || errors.Is(err, ErrForbidden) {
		return zero, ErrReviewerActionEvidenceDenied
	}
	if err != nil || ctx.Err() != nil {
		return zero, ErrReviewerActionEvidenceUnavailable
	}
	if resolved.TenantID != intent.TenantID || resolved.OperationID != intent.OperationID ||
		resolved.RunID != submission.RunID || resolved.DecisionID != submission.DecisionID ||
		resolved.PlanID != submission.PlanID || resolved.PlanHash != submission.PlanHash ||
		resolved.StepID != submission.StepID || resolved.Capability.ID != submission.Capability.ID ||
		resolved.Capability.Version != submission.Capability.Version || resolved.ResourceRef != submission.ResourceRef ||
		resolved.PolicyVersion != intent.PolicyRevision {
		return zero, ErrReviewerActionEvidenceDenied
	}
	hash, err := action.ActionHash(resolved)
	if err != nil {
		return zero, ErrReviewerActionEvidenceDenied
	}
	expected := resolved
	expected.Arguments = submission.Arguments
	if !action.ApprovalMatchesActionHash(hash, expected) || hash != intent.ActionHash {
		return zero, ErrReviewerActionEvidenceDenied
	}
	return hash, nil
}

type reviewerActionEvidenceHandler struct {
	resolver *ReviewerActionEvidenceResolver
	peer     string
	tenant   string
}

func NewReviewerActionEvidenceHandler(resolver *ReviewerActionEvidenceResolver, expectedACPIdentity, tenant string) (http.Handler, error) {
	identity, err := url.Parse(expectedACPIdentity)
	if nilAuthority(resolver) || err != nil || identity.Scheme != "spiffe" ||
		identity.Host == "" || identity.Host != identity.Hostname() ||
		identity.User != nil || identity.Opaque != "" || identity.RawQuery != "" ||
		identity.ForceQuery || identity.Fragment != "" || identity.RawPath != "" ||
		identity.String() != expectedACPIdentity || !validIdentity(tenant) {
		return nil, ErrReviewerActionEvidenceUnavailable
	}
	if _, err := validateRuntimeSPIFFE(expectedACPIdentity, identity.Host); err != nil {
		return nil, ErrReviewerActionEvidenceUnavailable
	}
	return &reviewerActionEvidenceHandler{resolver: resolver, peer: expectedACPIdentity, tenant: tenant}, nil
}

func (h *reviewerActionEvidenceHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'")
	if h == nil || nilAuthority(h.resolver) || r == nil {
		http.Error(w, "reviewer action evidence unavailable", http.StatusServiceUnavailable)
		return
	}
	if r.URL == nil || r.URL.Path != ReviewerActionEvidencePath || r.URL.RawQuery != "" || r.URL.ForceQuery {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !reviewerActionEvidencePeerVerified(r.TLS, h.peer) {
		http.Error(w, "pinned ACP mTLS identity required", http.StatusUnauthorized)
		return
	}
	contentTypes := r.Header.Values("Content-Type")
	if len(contentTypes) != 1 {
		http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
		return
	}
	mediaType, params, err := mime.ParseMediaType(contentTypes[0])
	if err != nil || mediaType != "application/json" || len(params) != 0 {
		http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
		return
	}
	if len(r.Header.Values("Content-Encoding")) != 0 || len(r.Header.Values("Authorization")) != 0 {
		http.Error(w, "unsupported authority request headers", http.StatusBadRequest)
		return
	}
	if r.Body == nil {
		http.Error(w, "missing authority request", http.StatusBadRequest)
		return
	}
	defer r.Body.Close()
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxReviewerActionEvidenceBody))
	if err != nil || len(raw) == 0 || len(raw) > maxReviewerActionEvidenceBody {
		http.Error(w, "invalid or oversized authority request", http.StatusBadRequest)
		return
	}
	var request ReviewerActionEvidenceRequest
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&request) != nil {
		http.Error(w, "invalid authority request", http.StatusBadRequest)
		return
	}
	var trailing any
	if decoder.Decode(&trailing) != io.EOF {
		http.Error(w, "trailing authority request data", http.StatusBadRequest)
		return
	}
	canonical, err := json.Marshal(request)
	if err != nil || !bytes.Equal(canonical, raw) || request.Intent.TenantID != h.tenant {
		http.Error(w, "noncanonical or out-of-scope authority request", http.StatusBadRequest)
		return
	}
	// The resolver deliberately performs two independent complete
	// authority reads. Bound their combined network/DB work without
	// extending the evidence, OAuth, policy or intent validity windows.
	// The caller's shorter cancellation deadline still prevails.
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	receipt, err := h.resolver.ResolveReviewerActionEvidence(ctx, request)
	if errors.Is(err, ErrReviewerActionEvidenceDenied) {
		http.Error(w, "reviewer action evidence denied", http.StatusForbidden)
		return
	}
	if err != nil || ctx.Err() != nil || !reviewerActionEvidencePeerVerified(r.TLS, h.peer) ||
		!receipt.ExpiresAt.After(time.Now().UTC()) ||
		receipt.ExpiresAt.After(time.Now().UTC().Add(2*time.Minute)) {
		http.Error(w, "reviewer action evidence unavailable", http.StatusServiceUnavailable)
		return
	}
	response, err := json.Marshal(receipt)
	if err != nil {
		http.Error(w, "reviewer action evidence unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(response)
}

func reviewerActionEvidencePeerVerified(state *tls.ConnectionState, expected string) bool {
	if state == nil || !state.HandshakeComplete || state.Version != tls.VersionTLS13 ||
		len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 {
		return false
	}
	leaf := state.PeerCertificates[0]
	now := time.Now()
	if leaf == nil || leaf.IsCA || len(leaf.URIs) != 1 || leaf.URIs[0] == nil ||
		leaf.URIs[0].String() != expected || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) ||
		leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		leaf.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 {
		return false
	}
	clientAuth := false
	for _, usage := range leaf.ExtKeyUsage {
		if usage == x509.ExtKeyUsageClientAuth {
			clientAuth = true
			break
		}
	}
	if !clientAuth {
		return false
	}
	verified := false
	for _, chain := range state.VerifiedChains {
		if len(chain) > 0 && chain[0] != nil && chain[0].Equal(leaf) {
			verified = true
			break
		}
	}
	return verified
}
