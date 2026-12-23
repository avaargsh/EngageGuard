package admission

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"time"

	"github.com/avaargsh/EngageGuard/internal/provider"
)

const fixtureMetricQuery = "max(checkout_request_latency_seconds)"

type fixtureMetricReceipt struct {
	Attempt       provider.Attempt
	Origin, Query string
	ObservedAt    time.Time
	Response      []byte
}
type signedFixtureMetricReceipt struct{ Payload, Signature []byte }

// The isolated checkout fixture exhibits 75ms actual latency. Validate the
// original Prometheus vector, including fresh timestamp and finite value,
// rather than trust a result label or replay the earlier Decision evidence.
func validateFixtureMetricResponse(raw []byte, now time.Time) error {
	var response struct {
		Status string
		Data   struct {
			ResultType string `json:"resultType"`
			Result     []struct{ Value []json.RawMessage }
		}
	}
	if json.Unmarshal(raw, &response) != nil || response.Status != "success" || response.Data.ResultType != "vector" ||
		len(response.Data.Result) != 1 || len(response.Data.Result[0].Value) != 2 {
		return errors.New("invalid single Prometheus vector")
	}
	var ts float64
	var text string
	if json.Unmarshal(response.Data.Result[0].Value[0], &ts) != nil || json.Unmarshal(response.Data.Result[0].Value[1], &text) != nil {
		return errors.New("invalid Prometheus value")
	}
	value, err := strconv.ParseFloat(text, 64)
	observed := time.Unix(0, int64(ts*float64(time.Second)))
	if err != nil || math.IsNaN(value) || math.IsInf(value, 0) || value <= 0.05 || value > 1 ||
		observed.Before(now.Add(-10*time.Second)) || observed.After(now.Add(time.Second)) {
		return errors.New("missing fresh isolated latency fault")
	}
	return nil
}
func collectFixtureMetrics(ctx context.Context, origin string, attempt provider.Attempt) (fixtureMetricReceipt, error) {
	var zero fixtureMetricReceipt
	client := &http.Client{Transport: &http.Transport{}, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/api/v1/query?query="+url.QueryEscape(fixtureMetricQuery), nil)
	if err != nil {
		return zero, err
	}
	res, err := client.Do(req)
	if err != nil {
		return zero, err
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 32769))
	now := time.Now().UTC().Truncate(time.Microsecond)
	if err != nil || res.StatusCode != http.StatusOK || len(raw) > 32768 || validateFixtureMetricResponse(raw, now) != nil {
		return zero, errors.New("actual Prometheus observation failed")
	}
	return fixtureMetricReceipt{Attempt: attempt, Origin: origin, Query: fixtureMetricQuery, ObservedAt: now, Response: raw}, nil
}

type fixtureMetricInspector struct{ path string }

func (i fixtureMetricInspector) Inspect(ctx context.Context, attempt provider.Attempt) (provider.Observation, error) {
	var zero provider.Observation
	if ctx.Err() != nil {
		return zero, ctx.Err()
	}
	raw, err := os.ReadFile(i.path)
	if err != nil || len(raw) > 128<<10 {
		return zero, errors.New("no bounded signed receipt")
	}
	var signed signedFixtureMetricReceipt
	var parsed fixtureMetricReceipt
	if json.Unmarshal(raw, &signed) != nil || json.Unmarshal(signed.Payload, &parsed) != nil || parsed.Attempt != attempt {
		return zero, errors.New("receipt does not bind exact attempt")
	}
	digest := sha256.Sum256(raw)
	h := hex.EncodeToString(digest[:])
	return provider.Observation{Outcome: provider.OutcomeFound, ProviderID: attempt.ProviderID, Evidence: raw, EvidenceDigest: h, ObservedAt: parsed.ObservedAt,
		Receipt: &provider.Receipt{ProviderID: attempt.ProviderID, ReceiptID: "fixture-metrics-" + attempt.AttemptID, TenantID: attempt.TenantID, OperationID: attempt.OperationID, AttemptID: attempt.AttemptID, IdempotencyKey: attempt.IdempotencyKey, ActionHash: attempt.ActionHash, Effect: provider.EffectApplied, EvidenceDigest: h, ObservedAt: parsed.ObservedAt}}, nil
}

type fixtureMetricVerifier struct {
	publicKey ed25519.PublicKey
	origin    string
}

func (v fixtureMetricVerifier) VerifierID() string { return "isolated-prometheus-read/fixture-v1" }
func (v fixtureMetricVerifier) Verify(ctx context.Context, attempt provider.Attempt, o provider.Observation) error {
	var signed signedFixtureMetricReceipt
	var r fixtureMetricReceipt
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if len(v.publicKey) != ed25519.PublicKeySize || json.Unmarshal(o.Evidence, &signed) != nil ||
		!ed25519.Verify(v.publicKey, signed.Payload, signed.Signature) || json.Unmarshal(signed.Payload, &r) != nil ||
		r.Attempt != attempt || r.Origin != v.origin || r.Query != fixtureMetricQuery || !r.ObservedAt.Equal(o.ObservedAt) ||
		o.Receipt == nil || o.Receipt.ReceiptID != "fixture-metrics-"+attempt.AttemptID ||
		o.Outcome != provider.OutcomeFound || o.Receipt.Effect != provider.EffectApplied ||
		r.ObservedAt.After(time.Now().Add(time.Second)) || r.ObservedAt.Before(time.Now().Add(-3*time.Minute)) ||
		validateFixtureMetricResponse(r.Response, r.ObservedAt) != nil {
		return errors.New("signed read evidence rejected")
	}
	// Reject ambiguous encodings (including unknown or duplicated signed fields).
	canonical, _ := json.Marshal(r)
	if !bytes.Equal(canonical, signed.Payload) {
		return errors.New("noncanonical receipt")
	}
	return nil
}
