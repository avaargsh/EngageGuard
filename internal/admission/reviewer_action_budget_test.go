package admission

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/avaargsh/EngageGuard/internal/acceptance/postgres"
	"github.com/avaargsh/EngageGuard/internal/action"
)

type boundedReviewResolver struct {
	inner *reviewResolvedStub
	delay time.Duration
}

func (r boundedReviewResolver) ResolveReviewAction(ctx context.Context, s postgres.AcceptedSubmission) (action.ActionRequest, error) {
	timer := time.NewTimer(r.delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return action.ActionRequest{}, ctx.Err()
	case <-timer.C:
		return r.inner.ResolveReviewAction(ctx, s)
	}
}
func TestReviewerEvidenceTwoLiveReadsWithinBoundedBudget(t *testing.T) {
	q, a, r := reviewerActionEvidenceFixture(t)
	resolver, err := NewReviewerActionEvidenceResolver(a, boundedReviewResolver{r, 2100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewReviewerActionEvidenceHandler(resolver, reviewerEvidenceTestPeer, "tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(q)
	req := httptest.NewRequest(http.MethodPost, ReviewerActionEvidencePath, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	req.TLS = reviewerActionEvidenceTLS(reviewerEvidenceTestPeer)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || r.calls != 2 {
		t.Fatalf("two authoritative reads with bounded total 4.2s failed: status=%d calls=%d", rec.Code, r.calls)
	}
}
