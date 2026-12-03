package admission

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

const acpReviewerPeer = "spiffe://platform.example/ns/acp/sa/acp-authority-api"
const acpReviewerClientPeer = "spiffe://platform.example/ns/guard/sa/engageguard"
const acpReviewerPath = "/internal/v1/guard-reviewer-permissions:verify"

type reviewerPermissionRequestWire struct {
	SchemaVersion string `json:"schema_version"`
	ActorID       string `json:"actor_id"`
	OperationID   string `json:"operation_id"`
	ActionHash    string `json:"action_hash"`
	Permission    string `json:"permission"`
	Challenge     string `json:"challenge"`
}

type reviewerPermissionReceiptWire struct {
	SchemaVersion string `json:"schema_version"`
	TenantID      string `json:"tenant_id"`
	ActorID       string `json:"actor_id"`
	OperationID   string `json:"operation_id"`
	ActionHash    string `json:"action_hash"`
	Permission    string `json:"permission"`
	Challenge     string `json:"challenge"`
	Status        string `json:"status"`
}

func TestACPReviewerPermissionClientUsesFreshChallengeAndExactMTLSReceipt(t *testing.T) {
	serverCert, roots := safetyServerCert(t, acpReviewerPeer)
	clientCA, signer, clientRoots := newTestTransportCA(t)
	credential := newTestTLSLeaf(t, clientCA, signer, true, acpReviewerClientPeer)
	var mu sync.Mutex
	var challenges []string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != acpReviewerPath || r.URL.RawQuery != "" ||
			r.Header.Get("Content-Type") != "application/json" ||
			r.Header.Get("Authorization") != "" || r.Header.Get("X-Tenant-ID") != "" {
			t.Errorf("unexpected ACP reviewer request: %s %s %#v", r.Method, r.URL.String(), r.Header)
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 2049))
		if err != nil || len(raw) == 0 || len(raw) > 2048 {
			t.Errorf("invalid ACP reviewer request body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var request reviewerPermissionRequestWire
		if json.Unmarshal(raw, &request) != nil {
			t.Error("invalid ACP reviewer request JSON")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		canonical, _ := json.Marshal(request)
		if string(canonical) != string(raw) || request.SchemaVersion != "acp.guard-reviewer-permission.v1" ||
			request.ActorID != "reviewer-1" || request.OperationID != "11111111-1111-4111-8111-111111111111" ||
			request.ActionHash != strings.Repeat("a", 64) || request.Permission != "approval.decide" ||
			len(request.Challenge) != 32 {
			t.Errorf("reviewer request was not canonical or exactly bound: %+v", request)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		challenges = append(challenges, request.Challenge)
		mu.Unlock()
		receipt := reviewerPermissionReceiptWire{
			SchemaVersion: request.SchemaVersion, TenantID: "tenant-1", ActorID: request.ActorID,
			OperationID: request.OperationID, ActionHash: request.ActionHash,
			Permission: request.Permission, Challenge: request.Challenge, Status: "VERIFIED",
		}
		body, _ := json.Marshal(receipt)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientRoots}
	srv.StartTLS()
	defer srv.Close()

	client, err := NewACPReviewerPermissionClient(srv.URL, acpReviewerPeer, "tenant-1", roots, credential)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	for i := 0; i < 2; i++ {
		if err := client.VerifyReviewerPermission(context.Background(), "reviewer-1",
			"11111111-1111-4111-8111-111111111111", strings.Repeat("a", 64), "approval.decide"); err != nil {
			t.Fatalf("authentic exact reviewer permission receipt rejected: %v", err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(challenges) != 2 || challenges[0] == challenges[1] {
		t.Fatalf("reviewer challenges were reused: %#v", challenges)
	}
}

func TestACPReviewerPermissionClientRejectsUnboundOrUnavailableReceipts(t *testing.T) {
	serverCert, roots := safetyServerCert(t, acpReviewerPeer)
	clientCA, signer, clientRoots := newTestTransportCA(t)
	credential := newTestTLSLeaf(t, clientCA, signer, true, acpReviewerClientPeer)
	var mode atomic.Value
	mode.Store("exact")
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 2049))
		if err != nil || len(raw) > 2048 {
			t.Errorf("request body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var request reviewerPermissionRequestWire
		if json.Unmarshal(raw, &request) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		receipt := reviewerPermissionReceiptWire{
			SchemaVersion: request.SchemaVersion, TenantID: "tenant-1", ActorID: request.ActorID,
			OperationID: request.OperationID, ActionHash: request.ActionHash,
			Permission: request.Permission, Challenge: request.Challenge, Status: "VERIFIED",
		}
		switch mode.Load().(string) {
		case "wrong-tenant":
			receipt.TenantID = "tenant-other"
		case "wrong-actor":
			receipt.ActorID = "attacker"
		case "wrong-operation":
			receipt.OperationID = "22222222-2222-4222-8222-222222222222"
		case "wrong-action":
			receipt.ActionHash = strings.Repeat("b", 64)
		case "wrong-permission":
			receipt.Permission = "approval.revoke"
		case "wrong-challenge":
			receipt.Challenge = strings.Repeat("c", 32)
		case "wrong-status":
			receipt.Status = "DENIED"
		case "forbidden":
			w.WriteHeader(http.StatusForbidden)
			return
		case "unavailable":
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		case "wrong-content-type":
			w.Header().Set("Content-Type", "text/plain")
		case "duplicate-content-type":
			w.Header().Add("Content-Type", "application/json")
			w.Header().Add("Content-Type", "text/plain")
		case "cacheable":
			w.Header().Set("Cache-Control", "public")
		case "compressed":
			w.Header().Set("Content-Encoding", "gzip")
		case "oversized":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = w.Write([]byte(strings.Repeat("x", 4097)))
			return
		}
		body, _ := json.Marshal(receipt)
		if mode.Load().(string) == "unknown-field" {
			body = append(body[:len(body)-1], []byte(`,"extra":"ignored"}`)...)
		}
		if mode.Load().(string) == "duplicate-field" {
			body = append(body[:len(body)-1], []byte(`,"tenant_id":"tenant-1"}`)...)
		}
		if len(w.Header().Values("Content-Type")) == 0 {
			w.Header().Set("Content-Type", "application/json")
		}
		if mode.Load().(string) != "cacheable" {
			w.Header().Set("Cache-Control", "no-store")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{serverCert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clientRoots}
	srv.StartTLS()
	defer srv.Close()
	client, err := NewACPReviewerPermissionClient(srv.URL, acpReviewerPeer, "tenant-1", roots, credential)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	cases := []struct {
		mode string
		want error
	}{
		{"wrong-tenant", ErrAuthorityUnavailable},
		{"wrong-actor", ErrAuthorityUnavailable},
		{"wrong-operation", ErrAuthorityUnavailable},
		{"wrong-action", ErrAuthorityUnavailable},
		{"wrong-permission", ErrAuthorityUnavailable},
		{"wrong-challenge", ErrAuthorityUnavailable},
		{"wrong-status", ErrAuthorityUnavailable},
		{"unknown-field", ErrAuthorityUnavailable},
		{"duplicate-field", ErrAuthorityUnavailable},
		{"wrong-content-type", ErrAuthorityUnavailable},
		{"duplicate-content-type", ErrAuthorityUnavailable},
		{"cacheable", ErrAuthorityUnavailable},
		{"compressed", ErrAuthorityUnavailable},
		{"oversized", ErrAuthorityUnavailable},
		{"forbidden", ErrForbidden},
		{"unavailable", ErrAuthorityUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.mode, func(t *testing.T) {
			mode.Store(tc.mode)
			err := client.VerifyReviewerPermission(context.Background(), "reviewer-1",
				"11111111-1111-4111-8111-111111111111", strings.Repeat("a", 64), "approval.decide")
			if !errors.Is(err, tc.want) {
				t.Fatalf("untrusted ACP reviewer response accepted: got %v want %v", err, tc.want)
			}
		})
	}
}

func TestACPReviewerPermissionClientRequiresPinnedMTLSCredentials(t *testing.T) {
	if _, err := NewACPReviewerPermissionClient("http://localhost:8080", acpReviewerPeer,
		"tenant-1", nil, tls.Certificate{}); !errors.Is(err, ErrAuthorityUnavailable) {
		t.Fatalf("plaintext or unpinned ACP reviewer authority accepted: %v", err)
	}
	if _, err := NewACPReviewerPermissionClient("https://example.test/path", acpReviewerPeer,
		"tenant-1", nil, tls.Certificate{}); !errors.Is(err, ErrAuthorityUnavailable) {
		t.Fatalf("non-root ACP reviewer origin accepted: %v", err)
	}
}
