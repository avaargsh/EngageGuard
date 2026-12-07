package admission

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/avaargsh/EngageGuard/internal/acceptance/postgres"
	"github.com/avaargsh/EngageGuard/internal/action"
)

type boundAdmissionFixture struct {
	calls    int
	identity postgres.OriginalRuntimeIdentity
	op       postgres.Operation
	err      error
}

func (f *boundAdmissionFixture) AcceptOriginalIdentity(_ context.Context, identity postgres.OriginalRuntimeIdentity, key string, raw []byte) (postgres.Operation, bool, error) {
	f.calls++
	f.identity = identity
	if f.err != nil {
		return postgres.Operation{}, false, f.err
	}
	digest, err := action.SubmissionDigest(raw)
	if err != nil {
		return postgres.Operation{}, false, err
	}
	if f.op.OperationID != "" {
		return f.op, false, nil
	}
	return postgres.Operation{OperationID: "11111111-1111-4111-8111-111111111111", TenantID: identity.TenantID,
		SubmissionKey: key, SubmissionDigest: digest, Status: "ACCEPTED"}, true, nil
}

func TestBoundAdmissionIdentityCandidate(t *testing.T) {
	state := verifiedClientTLS(t, runtimeSPIFFE)
	root := state.VerifiedChains[0][len(state.VerifiedChains[0])-1]
	resolver, err := NewSPIFFEMTLSResolver("platform.example", map[string]Principal{runtimeSPIFFE: boundRuntime()}, root)
	if err != nil {
		t.Fatal(err)
	}
	verifier := &fakeVerifier{}
	store := &boundAdmissionFixture{}
	h := newBoundAdmissionCandidateHandler(resolver, verifier, store)
	request := func(trusted bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/action-submissions", strings.NewReader(goodBody()))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", "bound-key")
		req.Header.Set("X-Tenant-ID", "forged-tenant")
		req.Header.Set("X-Actor-ID", "forged-actor")
		if trusted {
			req.TLS = state
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	if rec := request(false); rec.Code != http.StatusUnauthorized || store.calls != 0 {
		t.Fatalf("no verified TLS accepted: %d calls=%d", rec.Code, store.calls)
	}
	rec := request(true)
	p := boundRuntime()
	pin := sha256.Sum256(root.Raw)
	want := postgres.OriginalRuntimeIdentity{
		SchemaVersion: "guard.original-runtime-identity.v1", TenantID: p.TenantID, SubjectID: p.SubjectID,
		ActorID: p.ActorID, WorkloadID: p.WorkloadID, ServiceID: p.ServiceID,
		SPIFFEID: runtimeSPIFFE, TrustRootSHA256: hex.EncodeToString(pin[:]),
	}
	if rec.Code != http.StatusCreated || store.calls != 1 || store.identity != want || verifier.lastPrincipal != p {
		t.Fatalf("bound admission mismatch: status=%d identity=%+v verifier=%+v", rec.Code, store.identity, verifier.lastPrincipal)
	}
	verifier.err = ErrForbidden
	if rec := request(true); rec.Code != http.StatusForbidden || store.calls != 1 {
		t.Fatalf("denied Run reached bound store: %d calls=%d", rec.Code, store.calls)
	}
	verifier.err = nil
	store.err = postgres.ErrOriginalIdentityConflict
	if rec := request(true); rec.Code != http.StatusConflict || store.calls != 2 {
		t.Fatalf("identity conflict: %d calls=%d", rec.Code, store.calls)
	}
	store.err = nil
	digest, err := action.SubmissionDigest([]byte(goodBody()))
	if err != nil {
		t.Fatal(err)
	}
	store.op = postgres.Operation{OperationID: "11111111-1111-4111-8111-111111111111", TenantID: p.TenantID,
		SubmissionKey: "bound-key", SubmissionDigest: digest, Status: "ACCEPTED"}
	if rec := request(true); rec.Code != http.StatusOK {
		t.Fatalf("exact replay failed: %d", rec.Code)
	}
	for _, bad := range []postgres.Operation{
		{OperationID: store.op.OperationID, TenantID: p.TenantID, SubmissionKey: "other-key", SubmissionDigest: digest, Status: "ACCEPTED"},
		{OperationID: store.op.OperationID, TenantID: p.TenantID, SubmissionKey: "bound-key", SubmissionDigest: strings.Repeat("b", 64), Status: "ACCEPTED"},
		{OperationID: "not-canonical-uuid", TenantID: p.TenantID, SubmissionKey: "bound-key", SubmissionDigest: digest, Status: "ACCEPTED"},
	} {
		store.op = bad
		if rec := request(true); rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("invalid receipt accepted: %+v status=%d", bad, rec.Code)
		}
	}
	t.Log("GUARD_BOUND_ADMISSION_CONTRACT_CANDIDATE_PASS identity=exact no_tls=denied run=denied conflict=denied receipt=verified production=false")
}
