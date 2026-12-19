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
	"sync/atomic"
	"testing"

	"github.com/avaargsh/EngageGuard/internal/approval"
)

func TestACPReviewerClientExactFreshReceipt(t *testing.T) {
	serverCert, roots := safetyServerCert(t, testACPPeer)
	clientCA, signer, clientRoots := newTestTransportCA(t)
	credential := newTestTLSLeaf(t, clientCA, signer, true, testGuardPeer)
	p := approval.Principal{TenantID: testACPTenant, ActorID: "reviewer-1"}
	operation := acpTestActionRequest().OperationID
	hash := strings.Repeat("a", 64)
	var mode atomic.Int32
	var calls atomic.Int32
	var prior atomic.Value
	prior.Store("")
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		raw, err := io.ReadAll(io.LimitReader(r.Body, 2049))
		var q acpReviewerRequest
		if err != nil || len(raw) == 0 || len(raw) > 2048 ||
			r.Method != http.MethodPost || r.URL.Path != acpReviewerPath || r.URL.RawQuery != "" ||
			r.Header.Get("Content-Type") != "application/json" ||
			r.Header.Get("Authorization") != "" || r.Header.Get("X-Tenant-ID") != "" ||
			json.Unmarshal(raw, &q) != nil || q.ActorID != p.ActorID ||
			q.OperationID != operation || q.ActionHash != hash || q.Permission != approval.DecidePermission ||
			q.SchemaVersion != acpReviewerSchema || len(q.Challenge) != 32 {
			t.Error("wrong reviewer permission request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		canonical, err := json.Marshal(q)
		if err != nil || string(canonical) != string(raw) {
			t.Error("noncanonical reviewer request")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		previous := prior.Load().(string)
		if q.Challenge == previous {
			t.Error("reused request challenge")
		}
		prior.Store(q.Challenge)
		v := acpReviewerReceipt{SchemaVersion: q.SchemaVersion, TenantID: p.TenantID, ActorID: q.ActorID,
			OperationID: q.OperationID, ActionHash: q.ActionHash, Permission: q.Permission, Challenge: q.Challenge, Status: "VERIFIED"}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		switch mode.Load() {
		case 1:
			v.ActorID = "other"
		case 2:
			v.TenantID = "other"
		case 3:
			v.ActionHash = strings.Repeat("b", 64)
		case 4:
			v.OperationID = "11111111-1111-4111-8111-111111111112"
		case 5:
			v.Permission = approval.QueryPermission
		case 6:
			v.Challenge = previous
		case 7:
			w.WriteHeader(http.StatusForbidden)
			return
		case 8:
			w.Header().Set("Cache-Control", "public")
		case 9:
			v.Status = "DENIED"
		case 10:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		case 11:
			w.Header().Set("Content-Type", "text/plain")
		case 12:
			w.Header().Add("Content-Type", "text/plain")
		case 13:
			w.Header().Set("Content-Encoding", "gzip")
		case 14:
			_, _ = w.Write([]byte(strings.Repeat("x", maxACPAuthorityReceipt+1)))
			return
		case 17:
			v.SchemaVersion = "other"
		case 18:
			w.Header().Add("Cache-Control", "no-store")
		}
		body, err := json.Marshal(v)
		if err != nil {
			t.Error(err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		switch mode.Load() {
		case 15:
			body = append(body[:len(body)-1], []byte(`,"extra":"ignored"}`)...)
		case 16:
			body = append(body[:len(body)-1], []byte(`,"tenant_id":"`+p.TenantID+`"}`)...)
		}
		_, _ = w.Write(body)
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAndVerifyClientCert,
		ClientCAs: clientRoots, Certificates: []tls.Certificate{serverCert}}
	server.StartTLS()
	defer server.Close()
	client, err := NewACPReviewerClient(server.URL, testACPPeer, p.TenantID, roots, credential)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	for i, name := range []string{"valid", "actor", "tenant", "hash", "operation", "permission", "replay", "denied", "cacheable", "wrong status", "outage",
		"wrong content type", "duplicate content type", "compressed", "oversized",
		"unknown field", "duplicate field", "wrong schema", "duplicate cache control"} {
		t.Run(name, func(t *testing.T) {
			mode.Store(int32(i))
			err := client.AuthorizeReviewer(context.Background(), p, operation, hash, approval.DecidePermission)
			var want error
			if i == 7 {
				want = approval.ErrForbidden
			} else if i != 0 {
				want = approval.ErrAuthority
			}
			if !errors.Is(err, want) {
				t.Fatalf("error=%v want=%v", err, want)
			}
		})
	}
	mode.Store(0)
	if err := client.AuthorizeReviewer(context.Background(), p, operation, hash, approval.DecidePermission); err != nil {
		t.Fatalf("exact receipt after rejection: %v", err)
	}
	before := calls.Load()
	foreign := p
	foreign.TenantID = "other"
	if err := client.AuthorizeReviewer(context.Background(), foreign, operation, hash, approval.DecidePermission); !errors.Is(err, approval.ErrForbidden) || calls.Load() != before {
		t.Fatal("cross-tenant permission request reached ACP")
	}
	for _, tc := range []struct {
		name       string
		principal  approval.Principal
		operation  string
		hash       string
		permission approval.Permission
	}{
		{"malformed actor", approval.Principal{TenantID: p.TenantID, ActorID: "bad actor"}, operation, hash, approval.DecidePermission},
		{"malformed operation", p, "not-a-uuid", hash, approval.DecidePermission},
		{"malformed hash", p, operation, strings.Repeat("A", 64), approval.DecidePermission},
		{"unknown permission", p, operation, hash, approval.Permission("approval.other")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := client.AuthorizeReviewer(context.Background(), tc.principal, tc.operation, tc.hash, tc.permission); !errors.Is(err, approval.ErrForbidden) || calls.Load() != before {
				t.Fatalf("invalid selector reached ACP: %v", err)
			}
		})
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := client.AuthorizeReviewer(canceled, p, operation, hash, approval.DecidePermission); !errors.Is(err, approval.ErrAuthority) || calls.Load() != before {
		t.Fatalf("canceled reviewer request reached ACP: %v", err)
	}
	if _, err := NewACPReviewerClient("http://localhost:8080", testACPPeer, p.TenantID, roots, credential); !errors.Is(err, approval.ErrAuthority) {
		t.Fatalf("plaintext reviewer authority accepted: %v", err)
	}
	if _, err := NewACPReviewerClient(server.URL+"/path", testACPPeer, p.TenantID, roots, credential); !errors.Is(err, approval.ErrAuthority) {
		t.Fatalf("non-root reviewer authority accepted: %v", err)
	}
}
