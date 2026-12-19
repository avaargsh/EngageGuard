// Package admission defines a fail-closed HTTP seam between authenticated
// Agent Runtime and Guard's admission-only PostgreSQL operation ledger.
// It has no capability to approve, permit, publish or execute side effects.
package admission

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"

	"github.com/avaargsh/EngageGuard/internal/acceptance/postgres"
	"github.com/avaargsh/EngageGuard/internal/action"
)

const maxHTTPSubmissionBytes = 64 * 1024

var (
	ErrUnauthenticated = errors.New("trusted runtime principal unavailable")
	ErrForbidden       = errors.New("runtime is not authorized for this run/plan")
)

// Principal must come from an authenticated deployment-resolved identity.
// Never construct this value from request headers or submission JSON.
type Principal struct {
	TenantID   string
	SubjectID  string
	ActorID    string
	WorkloadID string
	ServiceID  string
}

// PrincipalResolver is an explicit required trust dependency. Its concrete
// implementation must validate mTLS/OIDC or a trusted auth gateway. This
// package supplies NO implementation or header fallback.
type PrincipalResolver interface {
	ResolvePrincipal(context.Context, *http.Request) (Principal, error)
}

// RunVerifier checks the authoritative Run, agent/release, Decision, PlanHash,
// step and capability against the already-resolved Principal. An unavailable
// authority is an error; cached or unchecked claims do not grant admission.
type RunVerifier interface {
	VerifySubmission(context.Context, Principal, action.ActionSubmission) error
}

// AcceptanceStore records intent only; it does not authorize or execute.
type AcceptanceStore interface {
	Accept(context.Context, string, string, []byte) (postgres.Operation, bool, error)
}

type handler struct {
	resolver PrincipalResolver
	verifier RunVerifier
	store    AcceptanceStore
	bound    boundAdmissionStore
	strict   bool
}

func NewHandler(resolver PrincipalResolver, verifier RunVerifier, store AcceptanceStore) http.Handler {
	return &handler{resolver: resolver, verifier: verifier, store: store}
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.URL.Path != "/v1/action-submissions" {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if nilAuthority(h.resolver) || nilAuthority(h.verifier) ||
		(h.strict && nilAuthority(h.bound)) || (!h.strict && nilAuthority(h.store)) {
		http.Error(w, "Guard admission authority unavailable", http.StatusServiceUnavailable)
		return
	}
	var principal Principal
	var identity postgres.OriginalRuntimeIdentity
	var err error
	if h.strict {
		principal, identity, err = resolveBoundAdmissionIdentity(r.Context(), h.resolver, r)
	} else {
		principal, err = h.resolver.ResolvePrincipal(r.Context(), r)
	}
	if err != nil {
		if errors.Is(err, ErrUnauthenticated) {
			http.Error(w, "unauthenticated", http.StatusUnauthorized)
		} else {
			http.Error(w, "Guard identity authority unavailable", http.StatusServiceUnavailable)
		}
		return
	}
	if principal.TenantID == "" || principal.SubjectID == "" || principal.ActorID == "" ||
		principal.WorkloadID == "" || principal.ServiceID == "" {
		http.Error(w, "unauthenticated", http.StatusUnauthorized)
		return
	}
	if principal.ServiceID != "agent-runtime" {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if !validIdentity(principal.TenantID) || !validIdentity(principal.SubjectID) ||
		!validIdentity(principal.ActorID) || !validIdentity(principal.WorkloadID) {
		http.Error(w, "unauthenticated", http.StatusUnauthorized)
		return
	}
	// Header.Get ignores additional values; do not let ambiguous wire
	// metadata reach RunVerifier or the accepted-intent writer.
	contentTypes := r.Header.Values("Content-Type")
	if len(contentTypes) != 1 {
		http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
		return
	}
	contentType, _, err := mime.ParseMediaType(contentTypes[0])
	if err != nil || contentType != "application/json" {
		http.Error(w, "Content-Type must be application/json", http.StatusUnsupportedMediaType)
		return
	}
	// Only exact, unencoded JSON bytes are part of the submission contract.
	// Do not interpret or ignore caller-declared representation transforms.
	if len(r.Header.Values("Content-Encoding")) != 0 {
		http.Error(w, "Content-Encoding is not supported", http.StatusUnsupportedMediaType)
		return
	}
	keys := r.Header.Values("Idempotency-Key")
	if len(keys) != 1 || action.ValidateSubmissionKey(keys[0]) != nil {
		http.Error(w, "invalid Idempotency-Key", http.StatusBadRequest)
		return
	}
	if r.Body == nil {
		http.Error(w, "missing submission", http.StatusBadRequest)
		return
	}
	defer r.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxHTTPSubmissionBytes+1))
	if err != nil || len(raw) > maxHTTPSubmissionBytes {
		http.Error(w, "invalid or oversized submission", http.StatusBadRequest)
		return
	}
	submission, err := action.ParseActionSubmission(raw)
	if err != nil {
		http.Error(w, "invalid ActionSubmission", http.StatusBadRequest)
		return
	}
	if err := h.verifier.VerifySubmission(r.Context(), principal, submission); err != nil {
		if errors.Is(err, ErrForbidden) {
			http.Error(w, "forbidden", http.StatusForbidden)
		} else {
			http.Error(w, "Guard Run authority unavailable", http.StatusServiceUnavailable)
		}
		return
	}
	var operation postgres.Operation
	var created bool
	if h.strict {
		if r.Context().Err() != nil {
			http.Error(w, "Guard admission unavailable", http.StatusServiceUnavailable)
			return
		}
		operation, created, err = h.bound.AcceptOriginalIdentity(r.Context(), identity, keys[0], raw)
	} else {
		operation, created, err = h.store.Accept(r.Context(), principal.TenantID, keys[0], raw)
	}
	if err != nil {
		if errors.Is(err, postgres.ErrConflict) || (h.strict && errors.Is(err, postgres.ErrOriginalIdentityConflict)) {
			http.Error(w, "idempotency key conflicts with a prior submission", http.StatusConflict)
		} else {
			http.Error(w, "Guard admission unavailable", http.StatusServiceUnavailable)
		}
		return
	}
	if operation.OperationID == "" || operation.Status != "ACCEPTED" || operation.TenantID != principal.TenantID ||
		(h.strict && !validBoundAdmissionReceipt(operation, keys[0], raw)) {
		http.Error(w, "invalid Guard admission receipt", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if created {
		w.WriteHeader(http.StatusCreated)
	} else {
		w.WriteHeader(http.StatusOK)
	}
	_ = json.NewEncoder(w).Encode(struct {
		OperationID string `json:"operation_id"`
		Status      string `json:"status"`
	}{
		OperationID: operation.OperationID,
		Status:      "ACCEPTED",
	})
}

// Restricted opaque identity syntax. It is NOT proof of identity; only the
// authenticated resolver and authoritative RunVerifier supply that proof.
func validIdentity(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
			continue
		}
		if i > 0 && (c == '.' || c == '_' || c == '-') {
			continue
		}
		return false
	}
	return true
}
