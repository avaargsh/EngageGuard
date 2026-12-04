package approval

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type httpReviewStub struct {
	record Record
	err    error
	calls  int
	op     string
	id     string
	event  string
	rev    uint64
	status Status
}

func (s *httpReviewStub) Query(_ context.Context, op, id string) (Record, error) {
	s.calls++
	s.op, s.id = op, id
	return s.record, s.err
}

func (s *httpReviewStub) QueryOperation(_ context.Context, op string) (Record, error) {
	s.calls++
	s.op = op
	return s.record, s.err
}

func (s *httpReviewStub) Decide(_ context.Context, op, id, event string, status Status, rev uint64) (Record, error) {
	s.calls++
	s.op, s.id, s.event, s.status, s.rev = op, id, event, status, rev
	return s.record, s.err
}

func (s *httpReviewStub) Revoke(_ context.Context, op, id, event string, rev uint64) (Record, error) {
	s.calls++
	s.op, s.id, s.event, s.rev = op, id, event, rev
	return s.record, s.err
}

func TestReviewHTTPBoundary(t *testing.T) {
	now := time.Now().UTC()
	binding := Binding{TenantID: "tenant", OperationID: "op", ActionHash: strings.Repeat("a", 64), PolicyVersion: "p1"}
	record, err := New("approval", binding, "requester", now, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	decided, err := Decide(record, Decision{ID: "d1", ApprovalID: record.ID, Binding: binding, Reviewer: "reviewer", Outcome: Approved}, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := Revoke(record, Revocation{ID: "r1", ApprovalID: record.ID, Binding: binding, Actor: "admin"}, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	query := `{"operation_id":"op","approval_id":"approval"}`
	decision := `{"operation_id":"op","approval_id":"approval","decision_id":"d1","outcome":"APPROVED","expected_revision":1}`
	revoke := `{"operation_id":"op","approval_id":"approval","revocation_id":"r1","expected_revision":1}`
	for _, tc := range []struct {
		name, route, body string
		status, calls     int
	}{
		{"query", "query", query, 200, 1},
		{"decision", "decide", decision, 200, 1},
		{"revoke", "revoke", revoke, 200, 1},
		{"unknown route", "other", query, 404, 0},
		{"caller tenant", "query", `{"operation_id":"op","approval_id":"approval","tenant_id":"other"}`, 400, 0},
		{"caller identity", "decide", strings.TrimSuffix(decision, "}") + `,"reviewer":"admin"}`, 400, 0},
		{"caller digest", "decide", strings.TrimSuffix(decision, "}") + `,"action_hash":"forged"}`, 400, 0},
		{"duplicate", "query", `{"operation_id":"op","operation_id":"other","approval_id":"approval"}`, 400, 0},
		{"case-folded field", "query", `{"OPERATION_ID":"op","approval_id":"approval"}`, 400, 0},
		{"trailing value", "query", query + "{}", 400, 0},
		{"zero revision", "decide", strings.Replace(decision, "revision\":1", "revision\":0", 1), 400, 0},
		{"invalid outcome", "decide", strings.Replace(decision, "APPROVED", "PENDING", 1), 400, 0},
		{"oversized", "query", strings.Repeat(" ", 4097) + query, 400, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := &httpReviewStub{record: record}
			if tc.name == "decision" {
				stub.record = decided
			} else if tc.name == "revoke" {
				stub.record = revoked
			}
			req := httptest.NewRequest(http.MethodPost, "/internal/v1/approvals:"+tc.route, strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			out := httptest.NewRecorder()
			NewReviewHandler(stub).ServeHTTP(out, req)
			if out.Code != tc.status || stub.calls != tc.calls {
				t.Fatalf("status=%d calls=%d body=%s", out.Code, stub.calls, out.Body.String())
			}
			if out.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("response must not be cached")
			}
			if tc.calls == 1 && (stub.op != "op" || stub.id != "approval") {
				t.Fatal("incorrect request binding")
			}
			if tc.name == "decision" && (stub.event != "d1" || stub.rev != 1 || stub.status != Approved) {
				t.Fatal("incorrect decision arguments")
			}
			if tc.name == "revoke" && (stub.event != "r1" || stub.rev != 1) {
				t.Fatal("incorrect revocation arguments")
			}
			if out.Code == 200 && (strings.Contains(out.Body.String(), "action_hash") || strings.Contains(out.Body.String(), "requester") || strings.Contains(out.Body.String(), "operation_id")) {
				t.Fatal("internal evidence leaked")
			}
		})
	}
	wrongID := record
	wrongID.ID = "other"
	wrongOp := record
	wrongOp.Binding.OperationID = "other"
	wrongDecision := decided
	wrongDecision.DecisionID = "other"
	wrongOutcome := decided
	wrongOutcome.Status = Rejected
	wrongRevocation := revoked
	wrongRevocation.RevocationID = "other"
	for _, tc := range []struct {
		name, route, body string
		record            Record
	}{
		{"wrong approval id", "query", query, wrongID},
		{"wrong operation id", "query", query, wrongOp},
		{"pending decision receipt", "decide", decision, record},
		{"wrong decision id", "decide", decision, wrongDecision},
		{"wrong outcome", "decide", decision, wrongOutcome},
		{"wrong revocation id", "revoke", revoke, wrongRevocation},
		{"not revoked", "revoke", revoke, record},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := &httpReviewStub{record: tc.record}
			req := httptest.NewRequest(http.MethodPost, "/internal/v1/approvals:"+tc.route, strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			out := httptest.NewRecorder()
			NewReviewHandler(stub).ServeHTTP(out, req)
			if out.Code != 503 || stub.calls != 1 {
				t.Fatalf("unexpected receipt accepted: status=%d calls=%d", out.Code, stub.calls)
			}
		})
	}
	t.Run("reject representation and method", func(t *testing.T) {
		for _, tc := range []struct {
			method, encoding string
			duplicate        bool
			status           int
		}{
			{http.MethodGet, "", false, 405},
			{http.MethodPost, "gzip", false, 415},
			{http.MethodPost, "", true, 415},
		} {
			stub := &httpReviewStub{record: record}
			req := httptest.NewRequest(tc.method, "/internal/v1/approvals:query", strings.NewReader(query))
			req.Header.Set("Content-Type", "application/json")
			if tc.encoding != "" {
				req.Header.Set("Content-Encoding", tc.encoding)
			}
			if tc.duplicate {
				req.Header.Add("Content-Type", "application/json")
			}
			out := httptest.NewRecorder()
			NewReviewHandler(stub).ServeHTTP(out, req)
			if out.Code != tc.status || stub.calls != 0 {
				t.Fatalf("status=%d calls=%d", out.Code, stub.calls)
			}
		}
	})
	t.Run("error mapping", func(t *testing.T) {
		for _, tc := range []struct {
			err    error
			status int
		}{
			{ErrUnauthenticated, 401},
			{ErrForbidden, 403},
			{ErrNotFound, 404},
			{ErrConflict, 409},
			{ErrInactive, 409},
			{ErrCommitUnknown, 503},
			{errors.New("private database error"), 503},
		} {
			stub := &httpReviewStub{err: tc.err}
			req := httptest.NewRequest(http.MethodPost, "/internal/v1/approvals:query", strings.NewReader(query))
			req.Header.Set("Content-Type", "application/json")
			out := httptest.NewRecorder()
			NewReviewHandler(stub).ServeHTTP(out, req)
			if out.Code != tc.status || strings.Contains(out.Body.String(), "private database error") {
				t.Fatalf("error mapping: %d %s", out.Code, out.Body.String())
			}
		}
	})
}

func TestQueryOperationHTTP(t *testing.T) {
	b := Binding{"tenant", "op", strings.Repeat("a", 64), "p1"}
	now := time.Now().UTC()
	r, err := New("recovered-id", b, "requester", now, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, body  string
		record      Record
		err         error
		code, calls int
	}{
		{"success", `{"operation_id":"op"}`, r, nil, 200, 1},
		{"caller tenant", `{"operation_id":"op","tenant_id":"other"}`, r, nil, 400, 0},
		{"caller approval", `{"operation_id":"op","approval_id":"recovered-id"}`, r, nil, 400, 0},
		{"caller hash", `{"operation_id":"op","action_hash":"forged"}`, r, nil, 400, 0},
		{"empty operation", `{"operation_id":""}`, r, nil, 400, 0},
		{"duplicate operation", `{"operation_id":"op","operation_id":"other"}`, r, nil, 400, 0},
		{"case folded", `{"Operation_ID":"op"}`, r, nil, 400, 0},
		{"wrong receipt", `{"operation_id":"other"}`, r, nil, 503, 1},
		{"missing", `{"operation_id":"op"}`, Record{}, ErrNotFound, 404, 1},
		{"forbidden", `{"operation_id":"op"}`, Record{}, ErrForbidden, 403, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stub := &httpReviewStub{record: tc.record, err: tc.err}
			req := httptest.NewRequest(http.MethodPost, "/internal/v1/approvals:query-operation", strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			out := httptest.NewRecorder()
			NewReviewHandler(stub).ServeHTTP(out, req)
			if out.Code != tc.code || stub.calls != tc.calls || out.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("status=%d calls=%d body=%s", out.Code, stub.calls, out.Body.String())
			}
			if tc.code == 200 {
				if stub.op != "op" || stub.id != "" || !strings.Contains(out.Body.String(), `"operation_id":"op"`) || !strings.Contains(out.Body.String(), `"approval_id":"recovered-id"`) || !strings.Contains(out.Body.String(), `"revision":1`) {
					t.Fatalf("wrong recovery receipt: %s", out.Body.String())
				}
				if strings.Contains(out.Body.String(), "requester") || strings.Contains(out.Body.String(), "action_hash") || strings.Contains(out.Body.String(), "tenant_id") {
					t.Fatal("private evidence disclosed")
				}
			}
		})
	}
}
