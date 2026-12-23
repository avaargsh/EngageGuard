package provider

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/avaargsh/EngageGuard/internal/action"
	"github.com/avaargsh/EngageGuard/internal/executorpep"
)

// The bounded local development adapter deliberately supports one existing
// SRE metric capability and one operator-pinned numeric loopback target.
const LocalMetricsProvider = "isolated-prometheus-read"
const LocalMetricsQuery = "max(checkout_request_latency_seconds)"

var ErrLocalMetricsRead = errors.New("local metrics read unavailable or already attempted")

type LocalMetricsScope struct {
	Attempt Attempt
	Origin  string
}

func (s LocalMetricsScope) valid() bool {
	u, err := url.Parse(s.Origin)
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.Port() == "" || u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.String() != s.Origin {
		return false
	}
	p, e := strconv.Atoi(u.Port())
	return e == nil && p > 0 && p <= 65535 && strconv.Itoa(p) == u.Port() && s.Attempt.ProviderID == LocalMetricsProvider && ValidateAttempt(s.Attempt) == nil
}

type LocalMetricsReceipt struct {
	Attempt       Attempt
	Origin, Query string
	ObservedAt    time.Time
	Response      []byte
}
type signedLocalMetricsReceipt struct{ Payload, Signature []byte }

func decodeLocalMetricsResponse(raw []byte, now time.Time) (float64, error) {
	var response struct {
		Status string
		Data   struct {
			ResultType string `json:"resultType"`
			Result     []struct{ Value []json.RawMessage }
		}
	}
	if len(raw) == 0 || len(raw) > 32768 || json.Unmarshal(raw, &response) != nil || response.Status != "success" || response.Data.ResultType != "vector" || len(response.Data.Result) != 1 || len(response.Data.Result[0].Value) != 2 {
		return 0, ErrLocalMetricsRead
	}
	var ts float64
	var str string
	if json.Unmarshal(response.Data.Result[0].Value[0], &ts) != nil || json.Unmarshal(response.Data.Result[0].Value[1], &str) != nil || math.IsNaN(ts) || math.IsInf(ts, 0) || ts < 0 || ts > float64(now.Add(time.Second).Unix())+1 {
		return 0, ErrLocalMetricsRead
	}
	value, err := strconv.ParseFloat(str, 64)
	observed := time.Unix(0, int64(ts*float64(time.Second)))
	if err != nil || math.IsNaN(value) || math.IsInf(value, 0) || value < 0 || observed.Before(now.Add(-10*time.Second)) || observed.After(now.Add(time.Second)) {
		return 0, ErrLocalMetricsRead
	}
	return value, nil
}
func localMetricsPath(path string) bool {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return false
	}
	d, err := os.Lstat(filepath.Dir(path))
	if err != nil || !d.IsDir() || d.Mode().Perm()&0077 != 0 {
		return false
	}
	s, ok := d.Sys().(*syscall.Stat_t)
	return ok && s.Uid == uint32(os.Geteuid())
}

// ExecuteLocalMetricsReadOnce performs the actual fixed loopback HTTP read
// only after the real resolved PEP and durably reserved attempt file. The
// absence/partial file after interruption is uncertainty, never permission
// to retry. The caller must use the configured same path for this attempt.
// No public endpoint exposes this adapter or chooses its query.
func ExecuteLocalMetricsReadOnce(ctx context.Context, scope LocalMetricsScope, path string, key ed25519.PrivateKey, gate *executorpep.ResolvedGate, peer *tls.ConnectionState, resolved action.ActionRequest) error {
	hash, err := action.ActionHash(resolved)
	if ctx == nil || ctx.Err() != nil || err != nil || !scope.valid() || len(key) != ed25519.PrivateKeySize || scope.Attempt.TenantID != resolved.TenantID || scope.Attempt.OperationID != resolved.OperationID || scope.Attempt.ActionHash != hash || resolved.Capability.ID != "sre.metrics.read" || resolved.Capability.Version != "1.0.0" || resolved.ResourceRef != "payments" || !bytes.Equal(resolved.Arguments, []byte("{}")) {
		return fmt.Errorf("%w: invalid local read scope", ErrLocalMetricsRead)
	}
	if !localMetricsPath(path) {
		return fmt.Errorf("%w: attempt directory is not private", ErrLocalMetricsRead)
	}
	if err = gate.Check(ctx, peer, scope.Attempt.PermitID, scope.Attempt.AttemptID, resolved); err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return fmt.Errorf("%w: attempt reservation failed", ErrLocalMetricsRead)
	}
	defer file.Close()
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return ErrLocalMetricsRead
	}
	err = dir.Sync()
	_ = dir.Close()
	if err != nil {
		return ErrLocalMetricsRead
	}
	if err = gate.Check(ctx, peer, scope.Attempt.PermitID, scope.Attempt.AttemptID, resolved); err != nil {
		return err
	}
	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scope.Origin+"/api/v1/query?query="+url.QueryEscape(LocalMetricsQuery), nil)
	if err != nil {
		return ErrLocalMetricsRead
	}
	res, err := client.Do(req)
	if err != nil {
		return ErrLocalMetricsRead
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, 32769))
	now := time.Now().UTC().Truncate(time.Microsecond)
	if err != nil || res.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: provider response failed", ErrLocalMetricsRead)
	}
	if _, err = decodeLocalMetricsResponse(raw, now); err != nil {
		return fmt.Errorf("%w: invalid or stale provider value", ErrLocalMetricsRead)
	}
	body, err := json.Marshal(LocalMetricsReceipt{scope.Attempt, scope.Origin, LocalMetricsQuery, now, raw})
	if err != nil {
		return ErrLocalMetricsRead
	}
	signed, err := json.Marshal(signedLocalMetricsReceipt{body, ed25519.Sign(key, body)})
	if err != nil {
		return ErrLocalMetricsRead
	}
	if _, err = file.Write(signed); err != nil || file.Sync() != nil {
		return ErrLocalMetricsRead
	}
	if err = file.Close(); err != nil {
		return ErrLocalMetricsRead
	}
	return nil
}

type LocalMetricsReceiptInspector struct{ Path string }

func (i LocalMetricsReceiptInspector) Inspect(ctx context.Context, a Attempt) (Observation, error) {
	var zero Observation
	if ctx == nil || ctx.Err() != nil || !localMetricsPath(i.Path) {
		return zero, ErrLocalMetricsRead
	}
	f, err := os.OpenFile(i.Path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return zero, ErrLocalMetricsRead
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return zero, ErrLocalMetricsRead
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) {
		return zero, ErrLocalMetricsRead
	}
	raw, err := io.ReadAll(io.LimitReader(f, 128<<10+1))
	if err != nil || len(raw) == 0 || len(raw) > 128<<10 {
		return zero, ErrLocalMetricsRead
	}
	var signed signedLocalMetricsReceipt
	var receipt LocalMetricsReceipt
	if json.Unmarshal(raw, &signed) != nil || json.Unmarshal(signed.Payload, &receipt) != nil || receipt.Attempt != a {
		return zero, ErrLocalMetricsRead
	}
	digest := sha256.Sum256(raw)
	hash := hex.EncodeToString(digest[:])
	return Observation{Outcome: OutcomeFound, ProviderID: a.ProviderID, Evidence: raw, EvidenceDigest: hash, ObservedAt: receipt.ObservedAt, Receipt: &Receipt{ProviderID: a.ProviderID, ReceiptID: "local-metrics-" + a.AttemptID, TenantID: a.TenantID, OperationID: a.OperationID, AttemptID: a.AttemptID, IdempotencyKey: a.IdempotencyKey, ActionHash: a.ActionHash, Effect: EffectApplied, EvidenceDigest: hash, ObservedAt: receipt.ObservedAt}}, nil
}

// Verification is independently configured with the expected scope and
// provider public key. No caller-supplied result label or trust key is used.
type LocalMetricsReceiptVerifier struct {
	scope  LocalMetricsScope
	public ed25519.PublicKey
}

func NewLocalMetricsReceiptVerifier(scope LocalMetricsScope, public ed25519.PublicKey) (*LocalMetricsReceiptVerifier, error) {
	if !scope.valid() || len(public) != ed25519.PublicKeySize {
		return nil, ErrLocalMetricsRead
	}
	return &LocalMetricsReceiptVerifier{scope: scope, public: bytes.Clone(public)}, nil
}
func (v *LocalMetricsReceiptVerifier) VerifierID() string {
	if v == nil {
		return ""
	}
	sum := sha256.Sum256(v.public)
	return "local-prometheus-read/v1/" + hex.EncodeToString(sum[:])
}
func (v *LocalMetricsReceiptVerifier) Verify(ctx context.Context, a Attempt, o Observation) error {
	_, err := v.VerifiedValue(ctx, a, o)
	return err
}
func (v *LocalMetricsReceiptVerifier) VerifiedValue(ctx context.Context, a Attempt, o Observation) (float64, error) {
	if v == nil || ctx == nil || ctx.Err() != nil || a != v.scope.Attempt || o.Outcome != OutcomeFound || o.Receipt == nil || o.Receipt.ReceiptID != "local-metrics-"+a.AttemptID || o.Receipt.Effect != EffectApplied || validateObservation(a, o) != nil {
		return 0, ErrLocalMetricsRead
	}
	var signed signedLocalMetricsReceipt
	var receipt LocalMetricsReceipt
	if json.Unmarshal(o.Evidence, &signed) != nil || !ed25519.Verify(v.public, signed.Payload, signed.Signature) || json.Unmarshal(signed.Payload, &receipt) != nil || receipt.Attempt != a || receipt.Origin != v.scope.Origin || receipt.Query != LocalMetricsQuery || !receipt.ObservedAt.Equal(o.ObservedAt) || receipt.ObservedAt.After(time.Now().Add(time.Second)) || receipt.ObservedAt.Before(time.Now().Add(-3*time.Minute)) {
		return 0, ErrLocalMetricsRead
	}
	outer, _ := json.Marshal(signed)
	inner, _ := json.Marshal(receipt)
	if !bytes.Equal(outer, o.Evidence) || !bytes.Equal(inner, signed.Payload) {
		return 0, ErrLocalMetricsRead
	}
	return decodeLocalMetricsResponse(receipt.Response, receipt.ObservedAt)
}
