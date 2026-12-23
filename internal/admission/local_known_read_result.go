package admission

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/avaargsh/EngageGuard/internal/acceptance/postgres"
	"github.com/avaargsh/EngageGuard/internal/action"
	"github.com/avaargsh/EngageGuard/internal/issuer"
	"github.com/avaargsh/EngageGuard/internal/provider"
)

const LocalKnownReadResultPath = "/internal/v1/known-read-result/"

type currentKnownReadAuthority interface {
	VerifyIssue(context.Context, action.ActionRequest) (issuer.Authorization, error)
}
type localKnownReadReceipt struct {
	SchemaVersion    string    `json:"schema_version"`
	TenantID         string    `json:"tenant_id"`
	RunID            string    `json:"run_id"`
	RuntimeAttemptID string    `json:"runtime_attempt_id"`
	TurnID           string    `json:"turn_id"`
	DecisionID       string    `json:"decision_id"`
	PlanHash         string    `json:"plan_hash"`
	StepID           string    `json:"step_id"`
	OperationID      string    `json:"operation_id"`
	PermitID         string    `json:"permit_id"`
	AttemptID        string    `json:"attempt_id"`
	ActionHash       string    `json:"action_hash"`
	EvidenceDigest   string    `json:"evidence_digest"`
	ReceiptID        string    `json:"receipt_id"`
	Value            string    `json:"value"`
	ObservedAt       time.Time `json:"observed_at"`
	ValidUntil       time.Time `json:"valid_until"`
}

// NewLocalKnownReadResultHandler exposes only one explicitly provisioned
// local development result to its original Runtime workload over mTLS. The
// current authority is rechecked independently before and after reading the
// immutable result; a historical success does not itself grant publication.
func NewLocalKnownReadResultHandler(peer string, root *x509.Certificate, attempt provider.Attempt, resolved action.ActionRequest, store *postgres.KnownReadResultStore, verifier *provider.LocalMetricsReceiptVerifier, authority currentKnownReadAuthority) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		deny := func() {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "KNOWN_READ_UNAVAILABLE"})
		}
		if r.Method != http.MethodGet || r.URL.Path != LocalKnownReadResultPath+attempt.OperationID || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("Authorization")) != 0 || len(r.Header.Values("X-Tenant-ID")) != 0 || r.TLS == nil || root == nil || store == nil || verifier == nil || authority == nil {
			deny()
			return
		}
		if len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 {
			deny()
			return
		}
		leaf := r.TLS.PeerCertificates[0]
		now := time.Now()
		if leaf == nil || leaf.IsCA || len(leaf.URIs) != 1 || leaf.URIs[0].String() != peer || now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
			deny()
			return
		}
		trusted := false
		for _, chain := range r.TLS.VerifiedChains {
			if len(chain) > 1 && chain[len(chain)-1].Equal(root) && chain[0].Equal(leaf) {
				trusted = true
			}
		}
		if !trusted {
			deny()
			return
		}
		current, err := authority.VerifyIssue(r.Context(), resolved)
		if err != nil {
			deny()
			return
		}
		result, err := store.ReadCurrent(r.Context(), attempt, resolved, current)
		if err != nil {
			deny()
			return
		}
		observation := provider.Observation{Outcome: provider.OutcomeFound, ProviderID: attempt.ProviderID, Evidence: result.Evidence, EvidenceDigest: result.EvidenceDigest, ObservedAt: result.ObservedAt, Receipt: &provider.Receipt{ProviderID: attempt.ProviderID, ReceiptID: result.ReceiptID, TenantID: attempt.TenantID, OperationID: attempt.OperationID, AttemptID: attempt.AttemptID, IdempotencyKey: attempt.IdempotencyKey, ActionHash: attempt.ActionHash, Effect: provider.EffectApplied, EvidenceDigest: result.EvidenceDigest, ObservedAt: result.ObservedAt}}
		value, err := verifier.VerifiedValue(r.Context(), attempt, observation)
		if err != nil || result.VerifierID != verifier.VerifierID() {
			deny()
			return
		}
		again, err := authority.VerifyIssue(r.Context(), resolved)
		if err != nil {
			deny()
			return
		}
		// Allow only a renewed expiry from the same authority identity.
		exp := again.ValidUntil
		again.ValidUntil = current.ValidUntil
		if again != current {
			deny()
			return
		}
		until := time.Now().UTC().Add(10 * time.Second)
		if current.ValidUntil.Before(until) {
			until = current.ValidUntil
		}
		if exp.Before(until) {
			until = exp
		}
		if !until.After(time.Now()) {
			deny()
			return
		}
		if _, err = store.ReadCurrent(r.Context(), attempt, resolved, current); err != nil {
			deny()
			return
		}
		_ = json.NewEncoder(w).Encode(localKnownReadReceipt{"guard.known-read-result.v1", attempt.TenantID, current.RunID, current.RuntimeAttemptID, current.TurnID, current.DecisionID, current.PlanHash, current.StepID, attempt.OperationID, attempt.PermitID, attempt.AttemptID, attempt.ActionHash, result.EvidenceDigest, result.ReceiptID, strconv.FormatFloat(value, 'g', -1, 64), result.ObservedAt, until.UTC().Truncate(time.Microsecond)})
	})
}
