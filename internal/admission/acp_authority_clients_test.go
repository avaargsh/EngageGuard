package admission

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/avaargsh/EngageGuard/internal/action"
)

const (
	testACPPeer          = "spiffe://platform.example/ns/acp/sa/guard-capability"
	testGuardPeer        = "spiffe://platform.example/ns/guard/sa/engageguard"
	testACPTenant        = "tenant-1"
	testACPPath          = "/internal/v1/guard-capabilities:verify"
	testACPProtectedPath = "/internal/v1/guard-protected-workspaces:verify"
)

type capabilityReceiptFixture struct {
	SchemaVersion     string `json:"schema_version"`
	RunID             string `json:"run_id"`
	AgentID           string `json:"agent_id"`
	AgentReleaseID    string `json:"agent_release_id"`
	SessionID         string `json:"session_id"`
	CapabilityID      string `json:"capability_id"`
	CapabilityVersion string `json:"capability_version"`
	ContractSHA256    string `json:"contract_sha256"`
	PolicyRevision    string `json:"policy_revision"`
	ResourceRef       string `json:"resource_ref"`
	Status            string `json:"status"`
	SubjectID         string `json:"subject_id,omitempty"`
	ToolBindingDigest string `json:"tool_binding_digest,omitempty"`
	Audience          string `json:"audience,omitempty"`
}

type protectedWorkspaceReceiptFixture struct {
	SchemaVersion     string `json:"schema_version"`
	RunID             string `json:"run_id"`
	AgentID           string `json:"agent_id"`
	AgentReleaseID    string `json:"agent_release_id"`
	SessionID         string `json:"session_id"`
	SubjectID         string `json:"subject_id"`
	CapabilityID      string `json:"capability_id"`
	CapabilityVersion string `json:"capability_version"`
	ContractSHA256    string `json:"contract_sha256"`
	ConfigDigest      string `json:"config_digest"`
	PolicyRevision    string `json:"policy_revision"`
	WorkspaceID       string `json:"workspace_id"`
	ToolBindingDigest string `json:"tool_binding_digest"`
	Audience          string `json:"audience"`
	Status            string `json:"status"`
}

func acpTestPrincipal() Principal {
	return Principal{
		TenantID: testACPTenant, SubjectID: "runtime-subject",
		ActorID: "runtime-actor", WorkloadID: "guard-runtime",
		ServiceID: "agent-runtime",
	}
}

func acpTestRun() RunSafetySnapshot {
	return RunSafetySnapshot{
		TenantID: testACPTenant, RunID: safetyRun,
		AgentID: "agent-1", AgentReleaseID: "release-1", SessionID: "session-1",
		Status: "RUNNING", BreakerState: "CLOSED", BreakerEpoch: 1, BreakerVersion: 1,
	}
}

func acpTestActionRequest() action.ActionRequest {
	return action.ActionRequest{
		SchemaVersion: "action-request.v1",
		TenantID:      testACPTenant,
		SubjectID:     "original-human-subject",
		ActorID:       "runtime-actor",
		WorkloadID:    "guard-runtime",
		AgentID:       "agent-1",
		RunID:         safetyRun,
		DecisionID:    "decision-1",
		PlanID:        "plan-1",
		PlanHash:      strings.Repeat("f", 64),
		StepID:        "step-1",
		OperationID:   "11111111-1111-4111-8111-111111111111",
		Capability: action.ActionCapabilityRef{
			ID:             "workspace.write",
			Version:        "1.0.0",
			ContractSHA256: strings.Repeat("c", 64),
		},
		ResourceRef:       "workspace-1",
		Arguments:         []byte(`{"path":"docs/approved.md","content_sha256":"` + strings.Repeat("b", 64) + `"}`),
		ToolBindingDigest: strings.Repeat("a", 64),
		PolicyVersion:     "policy-1",
		Audience:          "trusted-workspace-executor",
	}
}
func acpTestSubmission(t *testing.T) action.ActionSubmission {
	t.Helper()
	submission := testGuardSubmission(t)
	submission.RunID = safetyRun
	submission.Capability = action.ActionCapabilitySelector{ID: "sre.metrics.read", Version: "1.0.0"}
	submission.ResourceRef = "payments"
	submission.Arguments = json.RawMessage("{}")
	if err := submission.Validate(); err != nil {
		t.Fatal(err)
	}
	return submission
}

func TestACPCapabilityClientBindsFreshReadOnlySourceAndRejectsEscalation(t *testing.T) {
	serverCert, roots := safetyServerCert(t, testACPPeer)
	clientCA, signer, clientRoots := newTestTransportCA(t)
	clientCert := newTestTLSLeaf(t, clientCA, signer, true, testGuardPeer)
	principal, run, submission := acpTestPrincipal(), acpTestRun(), acpTestSubmission(t)

	receipt := capabilityReceiptFixture{
		SchemaVersion: "acp.guard-capability.v1", RunID: run.RunID,
		AgentID: run.AgentID, AgentReleaseID: run.AgentReleaseID, SessionID: run.SessionID,
		CapabilityID: submission.Capability.ID, CapabilityVersion: submission.Capability.Version,
		ContractSHA256: strings.Repeat("c", 64), PolicyRevision: "policy-1",
		ResourceRef: submission.ResourceRef, Status: "VERIFIED",
	}
	body, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	var wire atomic.Value
	wire.Store(string(body))
	var status atomic.Int32
	status.Store(http.StatusOK)
	var calls atomic.Int32
	var excessiveHeaders atomic.Bool
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != testACPPath ||
			r.Header.Get("Content-Type") != "application/json" ||
			r.Header.Get("Accept-Encoding") != "identity" ||
			r.Header.Get("Cache-Control") != "no-store" ||
			r.Header.Get("Authorization") != "" || r.Header.Get("X-Tenant-ID") != "" {
			t.Error("Guard sent an unexpected ACP capability request")
		}
		var request map[string]any
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil ||
			request["schema_version"] != "acp.guard-capability.v1" ||
			request["run_id"] != run.RunID || request["agent_id"] != run.AgentID ||
			request["agent_release_id"] != run.AgentReleaseID ||
			request["session_id"] != run.SessionID ||
			request["capability_id"] != submission.Capability.ID ||
			request["capability_version"] != submission.Capability.Version ||
			request["resource_ref"] != submission.ResourceRef {
			t.Error("ACP selector was not derived from the live Runtime snapshot and submission")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if excessiveHeaders.Load() {
			w.Header().Set("X-Untrusted-Excessive-Metadata", strings.Repeat("X", 16*1024))
		}
		w.WriteHeader(int(status.Load()))
		_, _ = w.Write([]byte(wire.Load().(string)))
	}))
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: clientRoots, Certificates: []tls.Certificate{serverCert},
	}
	server.StartTLS()
	defer server.Close()

	client, err := NewACPCapabilityClient(server.URL, testACPPeer, principal.TenantID, roots, clientCert)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()

	if err := client.VerifyCapabilityAccess(context.Background(), principal, run, submission); err != nil {
		t.Fatalf("fresh source-pinned ACP capability was denied: %v", err)
	}
	observation, err := client.observeCapabilityAccess(context.Background(), principal, run, submission)
	if err != nil || observation.ContractSHA256 != receipt.ContractSHA256 || observation.PolicyRevision != receipt.PolicyRevision {
		t.Fatalf("validated ACP observation not preserved: %+v %v", observation, err)
	}

	t.Run("oversized authenticated response headers", func(t *testing.T) {
		before := calls.Load()
		excessiveHeaders.Store(true)
		defer excessiveHeaders.Store(false)
		got, err := client.observeCapabilityAccess(context.Background(), principal, run, submission)
		if !errors.Is(err, ErrAuthorityUnavailable) || got != (acpCapabilityObservation{}) || calls.Load() != before+1 {
			t.Fatalf("oversized ACP capability metadata produced evidence: %+v %v calls=%d", got, err, calls.Load()-before)
		}
	})
	if got, err := client.observeCapabilityAccess(context.Background(), principal, run, submission); err != nil || got != observation {
		t.Fatalf("fresh ACP receipt did not recover after header rejection: %+v %v", got, err)
	}
	initialCalls := calls.Load()

	mutating := submission
	mutating.Capability.ID = "workspace.write"
	if err := client.VerifyCapabilityAccess(context.Background(), principal, run, mutating); !errors.Is(err, ErrForbidden) || calls.Load() != initialCalls {
		t.Fatalf("read-only capability client allowed or queried a write action: err=%v calls=%d", err, calls.Load())
	}
	foreign := principal
	foreign.TenantID = "tenant-foreign"
	if err := client.VerifyCapabilityAccess(context.Background(), foreign, run, submission); !errors.Is(err, ErrForbidden) || calls.Load() != initialCalls {
		t.Fatalf("foreign tenant reached ACP: err=%v calls=%d", err, calls.Load())
	}
	for _, tc := range []struct {
		name   string
		mutate func(*RunSafetySnapshot)
	}{
		{"non-ASCII agent", func(r *RunSafetySnapshot) { r.AgentID = "agent-\u200b-1" }},
		{"non-ASCII release", func(r *RunSafetySnapshot) { r.AgentReleaseID = "release-\u202e-1" }},
		{"non-ASCII session", func(r *RunSafetySnapshot) { r.SessionID = "session-é" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := run
			tc.mutate(&candidate)
			if err := client.VerifyCapabilityAccess(context.Background(), principal, candidate, submission); !errors.Is(err, ErrForbidden) {
				t.Fatalf("non-ASCII Runtime identity accepted: %v", err)
			}
			if calls.Load() != initialCalls {
				t.Fatalf("non-ASCII Runtime identity reached ACP: calls=%d", calls.Load())
			}
		})
	}

	for _, tc := range []struct{ name, body string }{
		{"wrong release", strings.Replace(string(body), `"agent_release_id":"release-1"`, `"agent_release_id":"release-attacker"`, 1)},
		{"wrong policy", strings.Replace(string(body), `"policy_revision":"policy-1"`, `"policy_revision":""`, 1)},
		{"non-ASCII policy revision", strings.Replace(string(body), `"policy_revision":"policy-1"`, `"policy_revision":"policy-é"`, 1)},
		{"bad digest", strings.Replace(string(body), strings.Repeat("c", 64), "bad", 1)},
		{"duplicate field", strings.Replace(string(body), `"status":"VERIFIED"`, `"status":"VERIFIED","status":"VERIFIED"`, 1)},
		{"unknown permit field", strings.Replace(string(body), `"status":"VERIFIED"`, `"status":"VERIFIED","permit":"forged"`, 1)},
		{"v1 subject field", strings.Replace(string(body), `"status":"VERIFIED"`, `"status":"VERIFIED","subject_id":"forged"`, 1)},
		{"v1 empty subject field", strings.Replace(string(body), `"status":"VERIFIED"`, `"status":"VERIFIED","subject_id":""`, 1)},
		{"trailing object", string(body) + " {}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire.Store(tc.body)
			got, err := client.observeCapabilityAccess(context.Background(), principal, run, submission)
			if !errors.Is(err, ErrAuthorityUnavailable) || got != (acpCapabilityObservation{}) {
				t.Fatalf("malformed ACP capability receipt produced evidence: %+v %v", got, err)
			}
		})
	}
	wire.Store(string(body))
	status.Store(http.StatusForbidden)
	if err := client.VerifyCapabilityAccess(context.Background(), principal, run, submission); !errors.Is(err, ErrForbidden) {
		t.Fatalf("live ACP denial was not preserved: %v", err)
	}
	status.Store(http.StatusServiceUnavailable)
	got, err := client.observeCapabilityAccess(context.Background(), principal, run, submission)
	if !errors.Is(err, ErrAuthorityUnavailable) || got != (acpCapabilityObservation{}) {
		t.Fatalf("ACP outage reused a previous positive receipt: %+v %v", got, err)
	}
	status.Store(http.StatusOK)

	wrongPeer, err := NewACPCapabilityClient(server.URL, "spiffe://platform.example/ns/acp/sa/other", principal.TenantID, roots, clientCert)
	if err != nil {
		t.Fatal(err)
	}
	defer wrongPeer.CloseIdleConnections()
	if err := wrongPeer.VerifyCapabilityAccess(context.Background(), principal, run, submission); !errors.Is(err, ErrAuthorityUnavailable) {
		t.Fatalf("wrong ACP SPIFFE peer was accepted: %v", err)
	}
}

func TestACPProtectedWorkspaceClientBindsExactResolvedActionAndNeverIssuesPermit(t *testing.T) {
	serverCert, roots := safetyServerCert(t, testACPPeer)
	clientCA, signer, clientRoots := newTestTransportCA(t)
	clientCert := newTestTLSLeaf(t, clientCA, signer, true, testGuardPeer)
	principal, run, resolved := acpTestPrincipal(), acpTestRun(), acpTestActionRequest()
	if err := resolved.Validate(); err != nil {
		t.Fatal(err)
	}

	receipt := protectedWorkspaceReceiptFixture{
		SchemaVersion: acpProtectedWorkspaceSchema,
		RunID:         run.RunID, AgentID: run.AgentID, AgentReleaseID: run.AgentReleaseID,
		SessionID: run.SessionID, SubjectID: resolved.SubjectID,
		CapabilityID: resolved.Capability.ID, CapabilityVersion: resolved.Capability.Version,
		ContractSHA256: resolved.Capability.ContractSHA256,
		ConfigDigest:   "sha256:" + strings.Repeat("d", 64),
		PolicyRevision: resolved.PolicyVersion, WorkspaceID: resolved.ResourceRef,
		ToolBindingDigest: resolved.ToolBindingDigest, Audience: resolved.Audience,
		Status: "VERIFIED",
	}
	body, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	var wire atomic.Value
	wire.Store(string(body))
	var status atomic.Int32
	status.Store(http.StatusOK)
	var calls atomic.Int32
	var excessiveHeaders atomic.Bool
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != testACPProtectedPath ||
			r.Header.Get("Content-Type") != "application/json" ||
			r.Header.Get("Authorization") != "" || r.Header.Get("X-Tenant-ID") != "" {
			t.Error("Guard sent an unexpected protected-workspace request")
		}
		var request map[string]any
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil ||
			request["schema_version"] != acpProtectedWorkspaceSchema ||
			request["run_id"] != run.RunID || request["agent_id"] != run.AgentID ||
			request["agent_release_id"] != run.AgentReleaseID ||
			request["session_id"] != run.SessionID || request["subject_id"] != resolved.SubjectID ||
			request["capability_id"] != resolved.Capability.ID ||
			request["capability_version"] != resolved.Capability.Version ||
			request["policy_revision"] != resolved.PolicyVersion ||
			request["workspace_id"] != resolved.ResourceRef ||
			request["tool_binding_digest"] != resolved.ToolBindingDigest ||
			request["audience"] != resolved.Audience {
			t.Error("protected selector was not derived from the trusted ActionRequest v1")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if excessiveHeaders.Load() {
			w.Header().Set("X-Untrusted-Excessive-Metadata", strings.Repeat("X", 16*1024))
		}
		w.WriteHeader(int(status.Load()))
		_, _ = w.Write([]byte(wire.Load().(string)))
	}))
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: clientRoots, Certificates: []tls.Certificate{serverCert},
	}
	server.StartTLS()
	defer server.Close()

	client, err := NewACPProtectedWorkspaceClient(server.URL, testACPPeer, principal.TenantID, roots, clientCert)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()

	observation, err := client.ObserveProtectedWorkspace(context.Background(), principal, run, resolved)
	if err != nil || observation.ContractSHA256 != receipt.ContractSHA256 ||
		observation.ConfigDigest != receipt.ConfigDigest || observation.PolicyRevision != receipt.PolicyRevision {
		t.Fatalf("fresh source-pinned ACP protected observation rejected: %+v %v", observation, err)
	}

	t.Run("oversized authenticated response headers", func(t *testing.T) {
		before := calls.Load()
		excessiveHeaders.Store(true)
		defer excessiveHeaders.Store(false)
		got, err := client.ObserveProtectedWorkspace(context.Background(), principal, run, resolved)
		if !errors.Is(err, ErrAuthorityUnavailable) || got != (ProtectedWorkspaceObservation{}) || calls.Load() != before+1 {
			t.Fatalf("oversized protected ACP metadata produced evidence: %+v %v calls=%d", got, err, calls.Load()-before)
		}
	})
	if got, err := client.ObserveProtectedWorkspace(context.Background(), principal, run, resolved); err != nil || got != observation {
		t.Fatalf("fresh protected ACP receipt did not recover after header rejection: %+v %v", got, err)
	}
	initialCalls := calls.Load()

	foreign := principal
	foreign.TenantID = "tenant-foreign"
	if _, err := client.ObserveProtectedWorkspace(context.Background(), foreign, run, resolved); !errors.Is(err, ErrForbidden) || calls.Load() != initialCalls {
		t.Fatalf("foreign tenant reached ACP protected route: err=%v calls=%d", err, calls.Load())
	}
	wrongVersion := resolved
	wrongVersion.Capability.Version = "2.0.0"
	if _, err := client.ObserveProtectedWorkspace(context.Background(), principal, run, wrongVersion); !errors.Is(err, ErrForbidden) || calls.Load() != initialCalls {
		t.Fatalf("unreviewed protected capability version reached ACP: err=%v calls=%d", err, calls.Load())
	}
	wrongActor := resolved
	wrongActor.ActorID = "different-actor"
	if _, err := client.ObserveProtectedWorkspace(context.Background(), principal, run, wrongActor); !errors.Is(err, ErrForbidden) || calls.Load() != initialCalls {
		t.Fatalf("ActionRequest actor not bound to authenticated Principal: err=%v calls=%d", err, calls.Load())
	}
	wrongWorkload := resolved
	wrongWorkload.WorkloadID = "different-workload"
	if _, err := client.ObserveProtectedWorkspace(context.Background(), principal, run, wrongWorkload); !errors.Is(err, ErrForbidden) || calls.Load() != initialCalls {
		t.Fatalf("ActionRequest workload not bound to authenticated Principal: err=%v calls=%d", err, calls.Load())
	}

	for _, tc := range []struct{ name, body string }{
		{"different subject", strings.Replace(string(body), `"subject_id":"original-human-subject"`, `"subject_id":"attacker"`, 1)},
		{"different binding", strings.Replace(string(body), strings.Repeat("a", 64), strings.Repeat("e", 64), 1)},
		{"different audience", strings.Replace(string(body), `"audience":"trusted-workspace-executor"`, `"audience":"untrusted"`, 1)},
		{"different workspace", strings.Replace(string(body), `"workspace_id":"workspace-1"`, `"workspace_id":"workspace-2"`, 1)},
		{"different policy", strings.Replace(string(body), `"policy_revision":"policy-1"`, `"policy_revision":"policy-2"`, 1)},
		{"bad contract digest", strings.Replace(string(body), strings.Repeat("c", 64), "bad", 1)},
		{"bad config digest", strings.Replace(string(body), strings.Repeat("d", 64), "bad", 1)},
		{"unknown permit field", strings.Replace(string(body), `"status":"VERIFIED"`, `"status":"VERIFIED","permit":"forged"`, 1)},
		{"duplicate field", strings.Replace(string(body), `"status":"VERIFIED"`, `"status":"VERIFIED","status":"VERIFIED"`, 1)},
		{"trailing object", string(body) + " {}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire.Store(tc.body)
			if _, err := client.ObserveProtectedWorkspace(context.Background(), principal, run, resolved); !errors.Is(err, ErrAuthorityUnavailable) {
				t.Fatalf("malformed ACP protected observation accepted: %v", err)
			}
		})
	}
	wire.Store(string(body))
	status.Store(http.StatusForbidden)
	if _, err := client.ObserveProtectedWorkspace(context.Background(), principal, run, resolved); !errors.Is(err, ErrForbidden) {
		t.Fatalf("live ACP protected-write denial was not preserved: %v", err)
	}
	status.Store(http.StatusServiceUnavailable)
	if _, err := client.ObserveProtectedWorkspace(context.Background(), principal, run, resolved); !errors.Is(err, ErrAuthorityUnavailable) {
		t.Fatalf("ACP outage reused a previous positive observation: %v", err)
	}
	status.Store(http.StatusOK)

	wrongPeer, err := NewACPProtectedWorkspaceClient(server.URL, "spiffe://platform.example/ns/acp/sa/other", principal.TenantID, roots, clientCert)
	if err != nil {
		t.Fatal(err)
	}
	defer wrongPeer.CloseIdleConnections()
	if _, err := wrongPeer.ObserveProtectedWorkspace(context.Background(), principal, run, resolved); !errors.Is(err, ErrAuthorityUnavailable) {
		t.Fatalf("wrong ACP SPIFFE peer was accepted: %v", err)
	}
}

func TestReadACPReceiptRejectsAmbiguousRepresentationMetadata(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(http.Header, *http.Response)
		body   string
	}{
		{
			name: "duplicate content type",
			mutate: func(h http.Header, _ *http.Response) {
				h.Add("Content-Type", "application/json")
			},
			body: "{}",
		},
		{
			name: "duplicate cache control",
			mutate: func(h http.Header, _ *http.Response) {
				h.Add("Cache-Control", "no-store")
			},
			body: "{}",
		},
		{
			name: "compressed representation",
			mutate: func(h http.Header, _ *http.Response) {
				h.Set("Content-Encoding", "gzip")
			},
			body: "{}",
		},
		{
			name: "transparent decompression",
			mutate: func(_ http.Header, response *http.Response) {
				response.Uncompressed = true
			},
			body: "{}",
		},
		{
			name: "wrong media type",
			mutate: func(h http.Header, _ *http.Response) {
				h.Set("Content-Type", "text/plain")
			},
			body: "{}",
		},
		{
			name: "cacheable receipt",
			mutate: func(h http.Header, _ *http.Response) {
				h.Set("Cache-Control", "public, max-age=60")
			},
			body: "{}",
		},
		{
			name:   "oversized receipt",
			mutate: func(http.Header, *http.Response) {},
			body:   strings.Repeat("x", maxACPAuthorityReceipt+1),
		},
		{
			name:   "invalid UTF-8",
			mutate: func(http.Header, *http.Response) {},
			body:   string([]byte{0xff}),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			headers := make(http.Header)
			headers.Set("Content-Type", "application/json")
			headers.Set("Cache-Control", "no-store")
			response := &http.Response{
				Header: headers,
				Body:   io.NopCloser(strings.NewReader(tc.body)),
			}
			tc.mutate(headers, response)
			if _, err := readACPReceipt(response); !errors.Is(err, ErrAuthorityUnavailable) {
				t.Fatalf("ambiguous ACP receipt metadata accepted: %v", err)
			}
		})
	}
}

func TestACPCapabilityClientRejectsMalformedAuthenticatedPrincipalBeforeNetwork(t *testing.T) {
	serverCert, roots := safetyServerCert(t, testACPPeer)
	clientCA, signer, clientRoots := newTestTransportCA(t)
	clientCert := newTestTLSLeaf(t, clientCA, signer, true, testGuardPeer)
	principal, run, submission := acpTestPrincipal(), acpTestRun(), acpTestSubmission(t)
	var calls atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write([]byte("{}"))
	}))
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: clientRoots, Certificates: []tls.Certificate{serverCert},
	}
	server.StartTLS()
	defer server.Close()
	client, err := NewACPCapabilityClient(server.URL, testACPPeer, principal.TenantID, roots, clientCert)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()

	mutations := map[string]func(*Principal){
		"empty subject":    func(p *Principal) { p.SubjectID = "" },
		"invalid subject":  func(p *Principal) { p.SubjectID = "subject-\u200b-1" },
		"empty actor":      func(p *Principal) { p.ActorID = "" },
		"invalid actor":    func(p *Principal) { p.ActorID = "actor with space" },
		"empty workload":   func(p *Principal) { p.WorkloadID = "" },
		"invalid workload": func(p *Principal) { p.WorkloadID = "-runtime" },
		"wrong service":    func(p *Principal) { p.ServiceID = "agent" },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			before := calls.Load()
			candidate := principal
			mutate(&candidate)
			if err := client.VerifyCapabilityAccess(context.Background(), candidate, run, submission); !errors.Is(err, ErrForbidden) {
				t.Fatalf("malformed principal accepted: %v", err)
			}
			if calls.Load() != before {
				t.Fatalf("malformed principal reached ACP authority: before=%d after=%d", before, calls.Load())
			}
		})
	}
}

func TestNewACPPinnedHTTPClientRejectsNonClientCredential(t *testing.T) {
	serverCert, roots := safetyServerCert(t, testACPPeer)
	clientCA, signer, _ := newTestTransportCA(t)
	serverOnly := newTestTLSLeaf(t, clientCA, signer, false, "")
	if _, err := NewACPCapabilityClient("https://acp.example", testACPPeer, testACPTenant, roots, serverOnly); !errors.Is(err, ErrAuthorityUnavailable) {
		t.Fatalf("serverAuth-only certificate accepted as Guard client identity: %v", err)
	}
	_ = serverCert
}

func TestACPReviewCapabilityClientRequiresOriginalSubjectWithoutLegacyFallback(t *testing.T) {
	serverCert, roots := safetyServerCert(t, testACPPeer)
	clientCA, signer, clientRoots := newTestTransportCA(t)
	clientCert := newTestTLSLeaf(t, clientCA, signer, true, testGuardPeer)
	principal, run, submission := acpTestPrincipal(), acpTestRun(), acpTestSubmission(t)
	receipt := capabilityReceiptFixture{
		SchemaVersion: acpReviewCapabilitySchema, RunID: run.RunID,
		AgentID: run.AgentID, AgentReleaseID: run.AgentReleaseID, SessionID: run.SessionID,
		CapabilityID: submission.Capability.ID, CapabilityVersion: submission.Capability.Version,
		ContractSHA256: strings.Repeat("c", 64), PolicyRevision: "policy-1",
		ResourceRef: submission.ResourceRef, Status: "VERIFIED", SubjectID: "original-admission-subject",
	}
	body, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	var wire atomic.Value
	wire.Store(string(body))
	var status atomic.Int32
	status.Store(http.StatusOK)
	var calls atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != acpReviewCapabilityPath ||
			r.Header.Get("Authorization") != "" || r.Header.Get("X-Tenant-ID") != "" {
			t.Error("review used an unexpected route or supplied authority")
		}
		var q map[string]any
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil || len(q) != 8 ||
			q["schema_version"] != acpReviewCapabilitySchema || q["run_id"] != run.RunID ||
			q["agent_id"] != run.AgentID || q["agent_release_id"] != run.AgentReleaseID ||
			q["session_id"] != run.SessionID || q["capability_id"] != submission.Capability.ID ||
			q["capability_version"] != submission.Capability.Version || q["resource_ref"] != submission.ResourceRef {
			t.Error("review request must contain only the eight scope selectors")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(int(status.Load()))
		_, _ = w.Write([]byte(wire.Load().(string)))
	}))
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: clientRoots, Certificates: []tls.Certificate{serverCert},
	}
	server.StartTLS()
	defer server.Close()
	client, err := NewACPCapabilityClient(server.URL, testACPPeer, principal.TenantID, roots, clientCert)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	observed, err := client.observeReviewCapabilityAccess(context.Background(), principal, run, submission)
	if err != nil || observed.SubjectID != receipt.SubjectID || observed.SubjectID == principal.SubjectID ||
		observed.ContractSHA256 != receipt.ContractSHA256 || observed.PolicyRevision != receipt.PolicyRevision {
		t.Fatalf("admission subject not preserved independently: %+v %v", observed, err)
	}
	subjectField := `,"subject_id":"original-admission-subject"`
	for _, tc := range []struct{ name, body string }{
		{"legacy schema", strings.Replace(string(body), acpReviewCapabilitySchema, acpCapabilitySchema, 1)},
		{"missing subject", strings.Replace(string(body), subjectField, "", 1)},
		{"empty subject", strings.Replace(string(body), "original-admission-subject", "", 1)},
		{"non-ASCII subject", strings.Replace(string(body), "original-admission-subject", "subject-é", 1)},
		{"space subject", strings.Replace(string(body), "original-admission-subject", "subject with space", 1)},
		{"oversized subject", strings.Replace(string(body), "original-admission-subject", strings.Repeat("s", 256), 1)},
		{"duplicate subject", strings.Replace(string(body), subjectField, subjectField+subjectField, 1)},
		{"unknown actor", strings.Replace(string(body), subjectField, subjectField+`,"actor_id":"forged"`, 1)},
		{"v2 binding fields", strings.Replace(string(body), subjectField, subjectField+`,"tool_binding_digest":"`+strings.Repeat("a", 64)+`","audience":"forged"`, 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire.Store(tc.body)
			before := calls.Load()
			got, err := client.observeReviewCapabilityAccess(context.Background(), principal, run, submission)
			if err == nil || got != (acpCapabilityObservation{}) || calls.Load() != before+1 {
				t.Fatalf("invalid review receipt accepted or retried: %+v %v", got, err)
			}
		})
	}
	wire.Store(string(body))
	for _, code := range []int{http.StatusNotFound, http.StatusForbidden, http.StatusServiceUnavailable} {
		status.Store(int32(code))
		before := calls.Load()
		got, err := client.observeReviewCapabilityAccess(context.Background(), principal, run, submission)
		if err == nil || got != (acpCapabilityObservation{}) || calls.Load() != before+1 {
			t.Fatalf("unavailable v2 must not fallback: status=%d %+v %v", code, got, err)
		}
	}
}

func TestACPBoundReviewCapabilityClientRequiresCompleteBindingWithoutDowngrade(t *testing.T) {
	serverCert, roots := safetyServerCert(t, testACPPeer)
	clientCA, signer, clientRoots := newTestTransportCA(t)
	clientCert := newTestTLSLeaf(t, clientCA, signer, true, testGuardPeer)
	principal, run, submission := acpTestPrincipal(), acpTestRun(), acpTestSubmission(t)
	receipt := capabilityReceiptFixture{
		SchemaVersion: acpBoundReviewCapabilitySchema, RunID: run.RunID,
		AgentID: run.AgentID, AgentReleaseID: run.AgentReleaseID, SessionID: run.SessionID,
		CapabilityID: submission.Capability.ID, CapabilityVersion: submission.Capability.Version,
		ContractSHA256: strings.Repeat("c", 64), PolicyRevision: "policy-1",
		ResourceRef: submission.ResourceRef, Status: "VERIFIED", SubjectID: "original-admission-subject",
		ToolBindingDigest: strings.Repeat("a", 64), Audience: "fixture-sre-executor",
	}
	body, err := json.Marshal(receipt)
	if err != nil {
		t.Fatal(err)
	}
	var wire atomic.Value
	wire.Store(string(body))
	var status atomic.Int32
	status.Store(http.StatusOK)
	var calls atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != http.MethodPost || r.URL.Path != acpBoundReviewCapabilityPath ||
			r.Header.Get("Authorization") != "" || r.Header.Get("X-Tenant-ID") != "" {
			t.Error("review used an unexpected route or supplied authority")
		}
		var q map[string]any
		if err := json.NewDecoder(r.Body).Decode(&q); err != nil || len(q) != 8 ||
			q["schema_version"] != acpBoundReviewCapabilitySchema || q["run_id"] != run.RunID ||
			q["agent_id"] != run.AgentID || q["agent_release_id"] != run.AgentReleaseID ||
			q["session_id"] != run.SessionID || q["capability_id"] != submission.Capability.ID ||
			q["capability_version"] != submission.Capability.Version || q["resource_ref"] != submission.ResourceRef {
			t.Error("review request must contain only the eight scope selectors")
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(int(status.Load()))
		_, _ = w.Write([]byte(wire.Load().(string)))
	}))
	server.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: clientRoots, Certificates: []tls.Certificate{serverCert},
	}
	server.StartTLS()
	defer server.Close()
	client, err := NewACPCapabilityClient(server.URL, testACPPeer, principal.TenantID, roots, clientCert)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	observed, err := client.observeBoundReviewCapabilityAccess(context.Background(), principal, run, submission)
	if err != nil || observed.SubjectID != receipt.SubjectID || observed.SubjectID == principal.SubjectID ||
		observed.ContractSHA256 != receipt.ContractSHA256 || observed.PolicyRevision != receipt.PolicyRevision ||
		observed.ToolBindingDigest != receipt.ToolBindingDigest || observed.Audience != receipt.Audience {
		t.Fatalf("complete release binding not preserved independently: %+v %v", observed, err)
	}
	bindingField := `,"tool_binding_digest":"` + strings.Repeat("a", 64) + `"`
	audienceField := `,"audience":"fixture-sre-executor"`
	for _, tc := range []struct{ name, body string }{
		{"v1 schema", strings.Replace(string(body), acpBoundReviewCapabilitySchema, acpCapabilitySchema, 1)},
		{"v2 schema", strings.Replace(string(body), acpBoundReviewCapabilitySchema, acpReviewCapabilitySchema, 1)},
		{"missing binding", strings.Replace(string(body), bindingField, "", 1)},
		{"invalid binding", strings.Replace(string(body), strings.Repeat("a", 64), "invalid", 1)},
		{"missing audience", strings.Replace(string(body), audienceField, "", 1)},
		{"empty audience", strings.Replace(string(body), "fixture-sre-executor", "", 1)},
		{"non-ASCII audience", strings.Replace(string(body), "fixture-sre-executor", "executor-é", 1)},
		{"duplicate binding", strings.Replace(string(body), bindingField, bindingField+bindingField, 1)},
		{"duplicate audience", strings.Replace(string(body), audienceField, audienceField+audienceField, 1)},
		{"unknown permit", strings.Replace(string(body), audienceField, audienceField+`,"permit":"forged"`, 1)},
		{"legacy subject omitted", strings.Replace(string(body), `,"subject_id":"original-admission-subject"`, "", 1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire.Store(tc.body)
			before := calls.Load()
			got, err := client.observeBoundReviewCapabilityAccess(context.Background(), principal, run, submission)
			if err == nil || got != (acpCapabilityObservation{}) || calls.Load() != before+1 {
				t.Fatalf("invalid review receipt accepted or retried: %+v %v", got, err)
			}
		})
	}
	wire.Store(string(body))
	for _, code := range []int{http.StatusNotFound, http.StatusForbidden, http.StatusServiceUnavailable} {
		status.Store(int32(code))
		before := calls.Load()
		got, err := client.observeBoundReviewCapabilityAccess(context.Background(), principal, run, submission)
		if err == nil || got != (acpCapabilityObservation{}) || calls.Load() != before+1 {
			t.Fatalf("unavailable v3 must not fallback: status=%d %+v %v", code, got, err)
		}
	}
}

const candidateComputeObservationPath = "/internal/candidate/v1/guard-protected-compute:observe"
const candidateComputeObservationSchema = "acp.guard-protected-compute-observation.candidate.v1"

type candidateComputeSelectorFixture struct {
	RunID             string `json:"run_id"`
	AgentID           string `json:"agent_id"`
	ReleaseID         string `json:"agent_release_id"`
	SessionID         string `json:"session_id"`
	SubjectID         string `json:"subject_id"`
	PolicyRevision    string `json:"policy_revision"`
	CapabilityID      string `json:"capability_id"`
	Version           string `json:"capability_version"`
	ResourceRef       string `json:"resource_ref"`
	ToolBindingDigest string `json:"tool_binding_digest"`
	Audience          string `json:"audience"`
}

type candidateComputeObservationRequestFixture struct {
	SchemaVersion string                          `json:"schema_version"`
	Selector      candidateComputeSelectorFixture `json:"selector"`
}

type candidateComputeObservationReceiptFixture struct {
	SchemaVersion     string                          `json:"schema_version"`
	Status            string                          `json:"status"`
	TenantID          string                          `json:"tenant_id"`
	ProjectID         string                          `json:"project_id"`
	Selector          candidateComputeSelectorFixture `json:"selector"`
	ConfigDigest      string                          `json:"config_digest"`
	ContractSHA256    string                          `json:"contract_sha256"`
	ReleaseValidUntil time.Time                       `json:"release_valid_until"`
}

// Test-only independent wire consumer of the ACP candidate at 85a7a34.
// No challenge or CCP request digest is carried by this wire version.
// An exact observation is NOT a Permit, an approval or effect authority.
func observeComputeCandidateFixture(ctx context.Context, base *acpAuthorityHTTPClient, expected candidateComputeObservationReceiptFixture) error {
	q := candidateComputeObservationRequestFixture{
		SchemaVersion: candidateComputeObservationSchema,
		Selector:      expected.Selector,
	}
	res, err := base.postJSON(ctx, candidateComputeObservationPath, q)
	if err != nil {
		return ErrAuthorityUnavailable
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusForbidden {
		return ErrForbidden
	}
	if res.StatusCode != http.StatusOK {
		return ErrAuthorityUnavailable
	}
	raw, err := readACPReceipt(res)
	if err != nil {
		return ErrAuthorityUnavailable
	}
	var got candidateComputeObservationReceiptFixture
	now := time.Now().UTC()
	if err := decodeCanonicalACPReceipt(raw, &got); err != nil || ctx.Err() != nil ||
		got.SchemaVersion != candidateComputeObservationSchema || got.Status != "OBSERVED" ||
		got.TenantID != base.tenant || got.TenantID != expected.TenantID ||
		got.ProjectID != expected.ProjectID || got.Selector != expected.Selector ||
		got.ConfigDigest != expected.ConfigDigest || got.ContractSHA256 != expected.ContractSHA256 ||
		!got.ReleaseValidUntil.Equal(expected.ReleaseValidUntil) ||
		!got.ReleaseValidUntil.After(now) || got.ReleaseValidUntil.After(now.Add(15*time.Minute)) {
		return ErrAuthorityUnavailable
	}
	return nil
}

func TestACPProtectedComputeCandidateWireObservation(t *testing.T) {
	serverCert, roots := safetyServerCert(t, testACPPeer)
	clientCA, signer, clientRoots := newTestTransportCA(t)
	credential := newTestTLSLeaf(t, clientCA, signer, true, testGuardPeer)
	run := acpTestRun()
	expected := candidateComputeObservationReceiptFixture{
		SchemaVersion: candidateComputeObservationSchema,
		Status:        "OBSERVED",
		TenantID:      testACPTenant,
		ProjectID:     "project-1",
		Selector: candidateComputeSelectorFixture{
			RunID: run.RunID, AgentID: run.AgentID, ReleaseID: run.AgentReleaseID,
			SessionID: run.SessionID, SubjectID: "subject-1", PolicyRevision: "policy-1",
			CapabilityID: action.ProposedComputeCreateCapability, Version: "1.0.0",
			ResourceRef: "agent-runtime/run/" + run.RunID, ToolBindingDigest: strings.Repeat("a", 64),
			Audience: "compute-control-panel",
		},
		ConfigDigest:      "sha256:" + strings.Repeat("b", 64),
		ContractSHA256:    strings.Repeat("c", 64),
		ReleaseValidUntil: time.Now().UTC().Truncate(time.Second).Add(5 * time.Minute),
	}
	cases := []struct {
		name   string
		mutate func(*candidateComputeObservationReceiptFixture)
		status int
		want   error
	}{
		{"exact", func(*candidateComputeObservationReceiptFixture) {}, http.StatusOK, nil},
		{"tenant", func(v *candidateComputeObservationReceiptFixture) { v.TenantID = "other" }, http.StatusOK, ErrAuthorityUnavailable},
		{"project", func(v *candidateComputeObservationReceiptFixture) { v.ProjectID = "other" }, http.StatusOK, ErrAuthorityUnavailable},
		{"run", func(v *candidateComputeObservationReceiptFixture) { v.Selector.RunID = "other" }, http.StatusOK, ErrAuthorityUnavailable},
		{"release", func(v *candidateComputeObservationReceiptFixture) { v.Selector.ReleaseID = "other" }, http.StatusOK, ErrAuthorityUnavailable},
		{"subject", func(v *candidateComputeObservationReceiptFixture) { v.Selector.SubjectID = "other" }, http.StatusOK, ErrAuthorityUnavailable},
		{"policy", func(v *candidateComputeObservationReceiptFixture) { v.Selector.PolicyRevision = "other" }, http.StatusOK, ErrAuthorityUnavailable},
		{"capability", func(v *candidateComputeObservationReceiptFixture) { v.Selector.CapabilityID = "other" }, http.StatusOK, ErrAuthorityUnavailable},
		{"resource", func(v *candidateComputeObservationReceiptFixture) { v.Selector.ResourceRef = "other" }, http.StatusOK, ErrAuthorityUnavailable},
		{"binding", func(v *candidateComputeObservationReceiptFixture) {
			v.Selector.ToolBindingDigest = strings.Repeat("d", 64)
		}, http.StatusOK, ErrAuthorityUnavailable},
		{"audience", func(v *candidateComputeObservationReceiptFixture) { v.Selector.Audience = "other" }, http.StatusOK, ErrAuthorityUnavailable},
		{"config", func(v *candidateComputeObservationReceiptFixture) {
			v.ConfigDigest = "sha256:" + strings.Repeat("d", 64)
		}, http.StatusOK, ErrAuthorityUnavailable},
		{"contract", func(v *candidateComputeObservationReceiptFixture) { v.ContractSHA256 = strings.Repeat("d", 64) }, http.StatusOK, ErrAuthorityUnavailable},
		{"expiry", func(v *candidateComputeObservationReceiptFixture) {
			v.ReleaseValidUntil = time.Now().UTC().Add(-time.Second)
		}, http.StatusOK, ErrAuthorityUnavailable},
		{"status", func(v *candidateComputeObservationReceiptFixture) { v.Status = "VERIFIED" }, http.StatusOK, ErrAuthorityUnavailable},
		{"revoked", func(*candidateComputeObservationReceiptFixture) {}, http.StatusForbidden, ErrForbidden},
		{"unavailable", func(*candidateComputeObservationReceiptFixture) {}, http.StatusServiceUnavailable, ErrAuthorityUnavailable},
	}
	var mode atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q candidateComputeObservationRequestFixture
		if r.Method != http.MethodPost || r.URL.Path != candidateComputeObservationPath ||
			r.Header.Get("Authorization") != "" || r.Header.Get("X-Tenant-ID") != "" ||
			json.NewDecoder(r.Body).Decode(&q) != nil ||
			q.SchemaVersion != candidateComputeObservationSchema || q.Selector != expected.Selector {
			t.Error("unexpected compute observation request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		tc := cases[mode.Load()]
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(tc.status)
		if tc.status == http.StatusOK {
			got := expected
			tc.mutate(&got)
			_ = json.NewEncoder(w).Encode(got)
		}
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: clientRoots, Certificates: []tls.Certificate{serverCert}}
	server.StartTLS()
	defer server.Close()
	base, err := newACPPinnedHTTPClient(server.URL, testACPPeer, expected.TenantID, roots, credential)
	if err != nil {
		t.Fatal(err)
	}
	defer base.closeIdleConnections()
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mode.Store(int32(i))
			if err := observeComputeCandidateFixture(context.Background(), base, expected); !errors.Is(err, tc.want) {
				t.Fatalf("observation result=%v want=%v", err, tc.want)
			}
		})
	}
	mode.Store(0)
	if err := observeComputeCandidateFixture(context.Background(), base, expected); err != nil {
		t.Fatalf("restored observation: %v", err)
	}
}

// TestExternalACPProtectedComputeCandidateObservation consumes the actual ACP
// candidate listener in a separate process. It is opt-in and does not issue a
// Permit or authorize an effect. The driver supplies disposable credentials.
func TestExternalACPProtectedComputeCandidateObservation(t *testing.T) {
	if os.Getenv("GUARD_COMPUTE_OBSERVATION_ORIGIN") == "" {
		t.Skip("external ACP protected compute observation only")
	}
	required := func(name string) string {
		t.Helper()
		value := os.Getenv(name)
		if value == "" {
			t.Fatalf("missing external observation fixture: %s", name)
		}
		return value
	}
	roots := x509.NewCertPool()
	rootPEM, err := os.ReadFile(required("GUARD_COMPUTE_OBSERVATION_ROOTS"))
	if err != nil || !roots.AppendCertsFromPEM(rootPEM) {
		t.Fatal("invalid fixture roots")
	}
	credential, err := tls.LoadX509KeyPair(
		required("GUARD_COMPUTE_OBSERVATION_CERT"),
		required("GUARD_COMPUTE_OBSERVATION_KEY"),
	)
	if err != nil {
		t.Fatal("invalid fixture credential")
	}
	raw, err := os.ReadFile(required("GUARD_COMPUTE_OBSERVATION_EXPECTED"))
	if err != nil {
		t.Fatal(err)
	}
	var expected candidateComputeObservationReceiptFixture
	if err := decodeCanonicalACPReceipt(raw, &expected); err != nil {
		t.Fatalf("invalid expected observation: %v", err)
	}
	if expected.SchemaVersion != candidateComputeObservationSchema ||
		expected.Status != "OBSERVED" || expected.TenantID == "" ||
		expected.ProjectID == "" {
		t.Fatal("invalid expected observation binding")
	}
	phase := required("GUARD_COMPUTE_OBSERVATION_PHASE")
	result := required("GUARD_COMPUTE_OBSERVATION_RESULT")
	var want error
	switch phase {
	case "observed", "restored":
		if result != "observed" {
			t.Fatal("unexpected positive phase expectation")
		}
	case "revoked":
		if result != "denied" {
			t.Fatal("unexpected revocation expectation")
		}
		want = ErrForbidden
	case "wrong_peer":
		if result != "unavailable" {
			t.Fatal("unexpected peer expectation")
		}
		want = ErrAuthorityUnavailable
	default:
		t.Fatalf("unknown phase %q", phase)
	}
	base, err := newACPPinnedHTTPClient(
		required("GUARD_COMPUTE_OBSERVATION_ORIGIN"),
		required("GUARD_COMPUTE_OBSERVATION_PEER"),
		expected.TenantID, roots, credential,
	)
	if err != nil {
		t.Fatalf("construct pinned observation client: %v", err)
	}
	defer base.closeIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	if err := observeComputeCandidateFixture(ctx, base, expected); !errors.Is(err, want) {
		t.Fatalf("phase %s: observation result=%v want=%v", phase, err, want)
	}
	if ctx.Err() != nil {
		t.Fatal("observation deadline exceeded")
	}
	t.Logf("GUARD_ACP_COMPUTE_OBSERVATION_PASS phase=%s result=%s", phase, result)
}
