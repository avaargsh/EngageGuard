package approval

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// MTLSReviewIdentity is a deliberately separate, explicitly provisioned
// reviewer identity namespace. It does not accept Runtime workload SPIFFE
// identities or forwarded identity headers. A certificate proves possession
// of a credential, not human presence or operation-level permission.
type MTLSReviewIdentity struct {
	domain   string
	roots    map[[32]byte]struct{}
	bindings map[string]Principal
}

type reviewIdentityKey struct{}

type verifiedReviewIdentity struct {
	owner     *MTLSReviewIdentity
	principal Principal
	expires   time.Time
}

func NewMTLSReviewIdentity(domain string, bindings map[string]Principal, roots ...*x509.Certificate) (*MTLSReviewIdentity, error) {
	if !validID(domain) || strings.ToLower(domain) != domain || strings.ContainsAny(domain, "/:@?#%") ||
		len(bindings) == 0 || len(roots) == 0 {
		return nil, ErrUnauthenticated
	}
	s := &MTLSReviewIdentity{domain: domain, roots: make(map[[32]byte]struct{}), bindings: make(map[string]Principal)}
	for _, root := range roots {
		if root == nil || len(root.Raw) == 0 || !root.IsCA || root.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, ErrUnauthenticated
		}
		s.roots[sha256.Sum256(root.Raw)] = struct{}{}
	}
	for identity, p := range bindings {
		if !s.validURI(identity) || !validID(p.TenantID) || !validID(p.ActorID) {
			return nil, ErrUnauthenticated
		}
		s.bindings[identity] = p
	}
	return s, nil
}

func (s *MTLSReviewIdentity) validURI(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "spiffe" || u.Host != s.domain || u.User != nil ||
		u.Opaque != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		u.RawPath != "" || u.String() != raw {
		return false
	}
	parts := strings.Split(u.Path, "/")
	return len(parts) == 3 && parts[0] == "" && parts[1] == "reviewer" &&
		validID(parts[2]) && !strings.ContainsAny(parts[2], "%?#")
}

func (s *MTLSReviewIdentity) authenticate(r *http.Request) (verifiedReviewIdentity, error) {
	denied := verifiedReviewIdentity{}
	if s == nil || r == nil || r.TLS == nil || !r.TLS.HandshakeComplete ||
		r.TLS.Version != tls.VersionTLS13 || len(r.TLS.PeerCertificates) == 0 {
		return denied, ErrUnauthenticated
	}
	leaf := r.TLS.PeerCertificates[0]
	now := time.Now()
	if leaf == nil || len(leaf.Raw) == 0 || leaf.IsCA || len(leaf.URIs) != 1 || leaf.URIs[0] == nil ||
		now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) ||
		leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
		leaf.KeyUsage&(x509.KeyUsageCertSign|x509.KeyUsageCRLSign) != 0 {
		return denied, ErrUnauthenticated
	}
	var explicitClientAuth bool
	for _, usage := range leaf.ExtKeyUsage {
		if usage == x509.ExtKeyUsageClientAuth {
			explicitClientAuth = true
		}
	}
	if !explicitClientAuth {
		return denied, ErrUnauthenticated
	}
	var expiry time.Time
	for _, chain := range r.TLS.VerifiedChains {
		if len(chain) < 2 || chain[0] == nil || !chain[0].Equal(leaf) {
			continue
		}
		root := chain[len(chain)-1]
		if root == nil || len(root.Raw) == 0 {
			continue
		}
		if _, ok := s.roots[sha256.Sum256(root.Raw)]; !ok {
			continue
		}
		until := leaf.NotAfter
		valid := true
		for _, cert := range chain {
			if cert == nil || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
				valid = false
				break
			}
			if cert.NotAfter.Before(until) {
				until = cert.NotAfter
			}
		}
		if valid && until.After(expiry) {
			expiry = until
		}
	}
	identity := leaf.URIs[0].String()
	p, known := s.bindings[identity]
	if expiry.IsZero() || !s.validURI(identity) || !known {
		return denied, ErrUnauthenticated
	}
	return verifiedReviewIdentity{owner: s, principal: p, expires: expiry}, nil
}

func (s *MTLSReviewIdentity) ResolveApprovalPrincipal(ctx context.Context) (Principal, error) {
	if s == nil || ctx == nil {
		return Principal{}, ErrUnauthenticated
	}
	v, ok := ctx.Value(reviewIdentityKey{}).(verifiedReviewIdentity)
	if !ok || v.owner != s || !time.Now().Before(v.expires) || ctx.Err() != nil {
		return Principal{}, ErrUnauthenticated
	}
	return v.principal, nil
}

// Handler constructs the entire review service so the identity resolver
// cannot be accidentally replaced by an unrelated permissive resolver.
// Serve only behind TLS 1.3 RequireAndVerifyClientCert with dedicated roots.
func (s *MTLSReviewIdentity) Handler(authority ReviewAuthority, store ReviewStore) (http.Handler, error) {
	if s == nil || len(s.roots) == 0 {
		return nil, errors.New("pinned reviewer identity required")
	}
	service, err := NewService(s, authority, store)
	if err != nil {
		return nil, err
	}
	next := NewReviewHandler(service)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		// This is an internal certificate endpoint, not a browser session.
		// Browser-mediated approval requires a separately authenticated BFF.
		if len(r.Header.Values("Origin")) != 0 || len(r.Header.Values("Cookie")) != 0 {
			http.Error(w, "browser session not supported", http.StatusForbidden)
			return
		}
		v, err := s.authenticate(r)
		if err != nil {
			http.Error(w, "unauthenticated", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), reviewIdentityKey{}, v)))
	}), nil
}
