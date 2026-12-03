package admission

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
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
		var q acpReviewerRequest
		if r.Method != http.MethodPost || r.URL.Path != acpReviewerPath ||
			r.Header.Get("Authorization") != "" || r.Header.Get("X-Tenant-ID") != "" ||
			json.NewDecoder(r.Body).Decode(&q) != nil || q.ActorID != p.ActorID ||
			q.OperationID != operation || q.ActionHash != hash || q.Permission != approval.DecidePermission ||
			q.SchemaVersion != acpReviewerSchema || len(q.Challenge) != 32 {
			t.Error("wrong reviewer permission request")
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
		}
		_ = json.NewEncoder(w).Encode(v)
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
	for i, name := range []string{"valid", "actor", "tenant", "hash", "operation", "permission", "replay", "denied", "cacheable", "wrong status", "outage"} {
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
	before := calls.Load()
	foreign := p
	foreign.TenantID = "other"
	if err := client.AuthorizeReviewer(context.Background(), foreign, operation, hash, approval.DecidePermission); !errors.Is(err, approval.ErrForbidden) || calls.Load() != before {
		t.Fatal("cross-tenant permission request reached ACP")
	}
}
