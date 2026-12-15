package admission

import (
	"context"
	"crypto/sha256"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestOriginalRuntimeIdentityRequiresPinnedVerifiedPrincipal(t *testing.T) {
	state := verifiedClientTLS(t, runtimeSPIFFE)
	root := state.VerifiedChains[0][len(state.VerifiedChains[0])-1]
	resolver, err := NewSPIFFEMTLSResolver("platform.example", map[string]Principal{runtimeSPIFFE: boundRuntime()}, root)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/action-submissions", nil)
	req.TLS = state
	req.Header.Set("X-Actor-ID", "spoofed-actor")
	req.Header.Set("X-Workload-ID", "spoofed-workload")
	got, err := resolver.resolveOriginalRuntimeIdentity(context.Background(), req)
	if err != nil || got.SchemaVersion != "guard.original-runtime-identity.v1" ||
		got.Principal != boundRuntime() || got.SPIFFEID != runtimeSPIFFE ||
		got.TrustRootSHA256 != sha256.Sum256(root.Raw) {
		t.Fatalf("original verified identity lost: %+v %v", got, err)
	}
	if !resolver.matchesOriginalRuntimeIdentity(got) {
		t.Fatal("original operator binding rejected")
	}
	changed := boundRuntime()
	changed.WorkloadID = "different-workload"
	rebound, err := NewSPIFFEMTLSResolver("platform.example", map[string]Principal{runtimeSPIFFE: changed}, root)
	if err != nil {
		t.Fatal(err)
	}
	if rebound.matchesOriginalRuntimeIdentity(got) {
		t.Fatal("rebound workload matched original admission")
	}
	foreign := verifiedClientTLS(t, runtimeSPIFFE)
	req.TLS = foreign
	if out, err := resolver.resolveOriginalRuntimeIdentity(context.Background(), req); !errors.Is(err, ErrUnauthenticated) || out != (originalRuntimeIdentity{}) {
		t.Fatalf("foreign CA produced original identity: %+v %v", out, err)
	}
	req.TLS = state
	unpinned, err := NewSPIFFEMTLSResolver("platform.example", map[string]Principal{runtimeSPIFFE: boundRuntime()})
	if err != nil {
		t.Fatal(err)
	}
	if out, err := unpinned.resolveOriginalRuntimeIdentity(context.Background(), req); !errors.Is(err, ErrUnauthenticated) || out != (originalRuntimeIdentity{}) {
		t.Fatalf("unpinned test resolver emitted durable identity: %+v %v", out, err)
	}
	if unpinned.matchesOriginalRuntimeIdentity(got) {
		t.Fatal("unpinned resolver revalidated durable identity")
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if out, err := resolver.resolveOriginalRuntimeIdentity(cancelled, req); !errors.Is(err, ErrUnauthenticated) || out != (originalRuntimeIdentity{}) {
		t.Fatalf("cancelled resolution returned identity: %+v %v", out, err)
	}
}
