package approval

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
)

const maxReviewRequestBytes = 4096

type ReviewService interface {
	Query(context.Context, string, string) (Record, error)
	QueryOperation(context.Context, string) (Record, error)
	Decide(context.Context, string, string, string, Status, uint64) (Record, error)
	Revoke(context.Context, string, string, string, uint64) (Record, error)
}

type reviewHandler struct{ service ReviewService }

// NewReviewHandler is an unmounted transport candidate. Its service must
// resolve authenticated identity from server-owned context. A production
// listener must independently enforce TLS, identity, and CSRF protections.
func NewReviewHandler(service ReviewService) http.Handler {
	return &reviewHandler{service: service}
}

type queryRequest struct {
	OperationID string `json:"operation_id"`
	ApprovalID  string `json:"approval_id"`
}

type queryOperationRequest struct {
	OperationID string `json:"operation_id"`
}

type decideRequest struct {
	OperationID      string `json:"operation_id"`
	ApprovalID       string `json:"approval_id"`
	DecisionID       string `json:"decision_id"`
	Outcome          Status `json:"outcome"`
	ExpectedRevision uint64 `json:"expected_revision"`
}

type revokeRequest struct {
	OperationID      string `json:"operation_id"`
	ApprovalID       string `json:"approval_id"`
	RevocationID     string `json:"revocation_id"`
	ExpectedRevision uint64 `json:"expected_revision"`
}

type reviewReceipt struct {
	OperationID string `json:"operation_id,omitempty"`
	ApprovalID  string `json:"approval_id"`
	Status      Status `json:"status"`
	Revision    uint64 `json:"revision"`
	Revoked     bool   `json:"revoked"`
	ExpiresAt   string `json:"expires_at"`
}

// Reuse the canonical struct encoding convention used by existing Guard
// authority clients. Reject duplicate, case-folded and unknown fields,
// trailing values and noncanonical encodings, rather than silently merging.
func decodeReviewRequest(raw []byte, dst any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return ErrInvalid
	}
	var extra any
	if err := d.Decode(&extra); err != io.EOF {
		return ErrInvalid
	}
	canonical, err := json.Marshal(dst)
	if err != nil || !bytes.Equal(canonical, bytes.TrimSpace(raw)) {
		return ErrInvalid
	}
	return nil
}

func (h *reviewHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	switch r.URL.Path {
	case "/internal/v1/approvals:query", "/internal/v1/approvals:query-operation", "/internal/v1/approvals:decide", "/internal/v1/approvals:revoke":
	default:
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.RawPath != "" {
		http.Error(w, "invalid request target", http.StatusBadRequest)
		return
	}
	if missingDependency(h.service) {
		http.Error(w, "approval service unavailable", http.StatusServiceUnavailable)
		return
	}
	types := r.Header.Values("Content-Type")
	if len(types) != 1 || len(r.Header.Values("Content-Encoding")) != 0 {
		http.Error(w, "unsupported representation", http.StatusUnsupportedMediaType)
		return
	}
	media, _, err := mime.ParseMediaType(types[0])
	if err != nil || media != "application/json" {
		http.Error(w, "unsupported representation", http.StatusUnsupportedMediaType)
		return
	}
	if r.Body == nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	defer r.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxReviewRequestBytes+1))
	if err != nil || len(raw) > maxReviewRequestBytes {
		http.Error(w, "invalid or oversized request", http.StatusBadRequest)
		return
	}
	var record Record
	var operation, approvalID, eventID string
	var outcome Status
	switch r.URL.Path {
	case "/internal/v1/approvals:query":
		var req queryRequest
		if decodeReviewRequest(raw, &req) != nil || !validID(req.OperationID) || !validID(req.ApprovalID) {
			http.Error(w, "invalid query", http.StatusBadRequest)
			return
		}
		operation, approvalID = req.OperationID, req.ApprovalID
		record, err = h.service.Query(r.Context(), req.OperationID, req.ApprovalID)
	case "/internal/v1/approvals:query-operation":
		var req queryOperationRequest
		if decodeReviewRequest(raw, &req) != nil || !validID(req.OperationID) {
			http.Error(w, "invalid operation query", http.StatusBadRequest)
			return
		}
		operation = req.OperationID
		record, err = h.service.QueryOperation(r.Context(), operation)
	case "/internal/v1/approvals:decide":
		var req decideRequest
		if decodeReviewRequest(raw, &req) != nil || !validID(req.OperationID) || !validID(req.ApprovalID) || !validID(req.DecisionID) || req.ExpectedRevision == 0 || (req.Outcome != Approved && req.Outcome != Rejected) {
			http.Error(w, "invalid decision", http.StatusBadRequest)
			return
		}
		operation, approvalID, eventID, outcome = req.OperationID, req.ApprovalID, req.DecisionID, req.Outcome
		record, err = h.service.Decide(r.Context(), req.OperationID, req.ApprovalID, req.DecisionID, req.Outcome, req.ExpectedRevision)
	case "/internal/v1/approvals:revoke":
		var req revokeRequest
		if decodeReviewRequest(raw, &req) != nil || !validID(req.OperationID) || !validID(req.ApprovalID) || !validID(req.RevocationID) || req.ExpectedRevision == 0 {
			http.Error(w, "invalid revocation", http.StatusBadRequest)
			return
		}
		operation, approvalID, eventID = req.OperationID, req.ApprovalID, req.RevocationID
		record, err = h.service.Revoke(r.Context(), req.OperationID, req.ApprovalID, req.RevocationID, req.ExpectedRevision)
	}
	if err != nil {
		writeReviewError(w, err)
		return
	}
	if !record.valid() || record.Binding.OperationID != operation ||
		(r.URL.Path != "/internal/v1/approvals:query-operation" && record.ID != approvalID) ||
		(r.URL.Path == "/internal/v1/approvals:decide" && (record.DecisionID != eventID || record.Status != outcome)) ||
		(r.URL.Path == "/internal/v1/approvals:revoke" && (record.RevocationID != eventID || record.RevokedAt.IsZero())) {
		http.Error(w, "invalid review receipt", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	receipt := reviewReceipt{
		ApprovalID: record.ID,
		Status:     record.Status,
		Revision:   record.Revision,
		Revoked:    !record.RevokedAt.IsZero(),
		ExpiresAt:  record.ExpiresAt.UTC().Format("2006-01-02T15:04:05.999999999Z07:00"),
	}
	// The new recovery route binds its receipt to the exact operation.
	// Preserve the established wire shape for query-by-ID and mutations.
	if r.URL.Path == "/internal/v1/approvals:query-operation" {
		receipt.OperationID = record.Binding.OperationID
	}
	_ = json.NewEncoder(w).Encode(receipt)
}

func writeReviewError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrCommitUnknown):
		http.Error(w, "commit outcome unknown; retry with the same request identity", http.StatusServiceUnavailable)
	case errors.Is(err, ErrUnauthenticated):
		http.Error(w, "unauthenticated", http.StatusUnauthorized)
	case errors.Is(err, ErrForbidden):
		http.Error(w, "forbidden", http.StatusForbidden)
	case errors.Is(err, ErrNotFound):
		http.Error(w, "not found", http.StatusNotFound)
	case errors.Is(err, ErrInvalid):
		http.Error(w, "invalid request", http.StatusBadRequest)
	case errors.Is(err, ErrConflict), errors.Is(err, ErrInactive):
		http.Error(w, "approval conflict or inactive", http.StatusConflict)
	default:
		http.Error(w, "approval service unavailable", http.StatusServiceUnavailable)
	}
}
