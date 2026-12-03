package admission

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const acpReviewerPermissionSchema = "acp.guard-reviewer-permission.v1"
const acpReviewerPermissionPath = "/internal/v1/guard-reviewer-permissions:verify"
const maxACPReviewerPermissionResponse = 4096

var (
	acpReviewerActorID     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}package admission

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const acpReviewerPermissionSchema = "acp.guard-reviewer-permission.v1"
const acpReviewerPermissionPath = "/internal/v1/guard-reviewer-permissions:verify"
const maxACPReviewerPermissionResponse = 4096

var (
)
	acpReviewerOperationID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}package admission

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const acpReviewerPermissionSchema = "acp.guard-reviewer-permission.v1"
const acpReviewerPermissionPath = "/internal/v1/guard-reviewer-permissions:verify"
const maxACPReviewerPermissionResponse = 4096

var (
)
	acpReviewerActionHash  = regexp.MustCompile(`^[0-9a-f]{64}package admission

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const acpReviewerPermissionSchema = "acp.guard-reviewer-permission.v1"
const acpReviewerPermissionPath = "/internal/v1/guard-reviewer-permissions:verify"
const maxACPReviewerPermissionResponse = 4096

var (
)
)

type acpReviewerPermissionRequest struct {
	SchemaVersion string `json:"schema_version"`
	ActorID       string `json:"actor_id"`
	OperationID   string `json:"operation_id"`
	ActionHash    string `json:"action_hash"`
	Permission    string `json:"permission"`
	Challenge     string `json:"challenge"`
}

type acpReviewerPermissionReceipt struct {
	SchemaVersion string `json:"schema_version"`
	TenantID      string `json:"tenant_id"`
	ActorID       string `json:"actor_id"`
	OperationID   string `json:"operation_id"`
	ActionHash    string `json:"action_hash"`
	Permission    string `json:"permission"`
	Challenge     string `json:"challenge"`
	Status        string `json:"status"`
}

// ReviewerPermissionAuthority is a point-in-time read of ACP's current
// explicit reviewer grant. actorID MUST come from Guard's authenticated
// reviewer identity context, never ActionSubmission or caller-controlled
// headers. This check is not an Approval fact, Permit or execution grant.
type ReviewerPermissionAuthority interface {
	VerifyReviewerPermission(context.Context, string, string, string, string) error
}

// ACPReviewerPermissionClient is the Guard-side mTLS client for ACP's
// dedicated reviewer permission listener. Tenant and ACP SPIFFE identity
// are pinned at construction; neither is accepted from an action request.
type ACPReviewerPermissionClient struct {
	origin string
	tenant string
	http   *http.Client
}

var _ ReviewerPermissionAuthority = (*ACPReviewerPermissionClient)(nil)

func NewACPReviewerPermissionClient(
	origin, expectedSPIFFE, tenant string, roots *x509.CertPool, credential tls.Certificate,
) (*ACPReviewerPermissionClient, error) {
	u, err := url.Parse(origin)
	identity, idErr := url.Parse(expectedSPIFFE)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil ||
		u.Opaque != "" || (u.Path != "" && u.Path != "/") || u.RawPath != "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.String() != origin ||
		idErr != nil || identity == nil || identity.Scheme != "spiffe" ||
		identity.Host == "" || identity.Port() != "" || identity.Path == "" ||
		identity.User != nil || identity.Opaque != "" || identity.RawPath != "" ||
		identity.RawQuery != "" || identity.ForceQuery || identity.Fragment != "" ||
		identity.String() != expectedSPIFFE || !validIdentity(tenant) ||
		roots == nil || len(roots.Subjects()) == 0 ||
		len(credential.Certificate) == 0 || credential.PrivateKey == nil {
		return nil, ErrAuthorityUnavailable
	}
	transport := &http.Transport{
		DisableKeepAlives:      true,
		TLSHandshakeTimeout:    3 * time.Second,
		ResponseHeaderTimeout:  5 * time.Second,
		MaxResponseHeaderBytes: 8 * 1024,
		TLSClientConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			RootCAs:      roots.Clone(),
			Certificates: []tls.Certificate{credential},
			VerifyConnection: func(state tls.ConnectionState) error {
				if state.Version != tls.VersionTLS13 || len(state.PeerCertificates) == 0 ||
					len(state.VerifiedChains) == 0 {
					return ErrAuthorityUnavailable
				}
				leaf := state.PeerCertificates[0]
				now := time.Now()
				if leaf == nil || leaf.IsCA || len(leaf.URIs) != 1 || leaf.URIs[0] == nil ||
					leaf.URIs[0].String() != expectedSPIFFE || now.Before(leaf.NotBefore) ||
					!now.Before(leaf.NotAfter) || leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
					return ErrAuthorityUnavailable
				}
				for _, usage := range leaf.ExtKeyUsage {
					if usage == x509.ExtKeyUsageServerAuth {
						return nil
					}
				}
				return ErrAuthorityUnavailable
			},
		},
	}
	return &ACPReviewerPermissionClient{
		origin: strings.TrimSuffix(u.String(), "/"),
		tenant: tenant,
		http: &http.Client{
			Timeout: 5 * time.Second, Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}, nil
}

func (c *ACPReviewerPermissionClient) CloseIdleConnections() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}

// VerifyReviewerPermission asks ACP for a fresh exact grant observation.
// The random challenge prevents a previous response from being replayed as
// the result of this request; the response must echo every pinned field.
func (c *ACPReviewerPermissionClient) VerifyReviewerPermission(
	ctx context.Context, actorID, operationID, actionHash, permission string,
) error {
	if c == nil || c.http == nil || ctx == nil || ctx.Err() != nil {
		return ErrAuthorityUnavailable
	}
	if !acpReviewerActorID.MatchString(actorID) ||
		!acpReviewerOperationID.MatchString(operationID) ||
		!acpReviewerActionHash.MatchString(actionHash) ||
		(permission != "approval.query" && permission != "approval.decide" && permission != "approval.revoke") {
		return ErrForbidden
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return ErrAuthorityUnavailable
	}
	requestPayload := acpReviewerPermissionRequest{
		SchemaVersion: acpReviewerPermissionSchema,
		ActorID:       actorID, OperationID: operationID, ActionHash: actionHash,
		Permission: permission, Challenge: hex.EncodeToString(nonce[:]),
	}
	raw, err := json.Marshal(requestPayload)
	if err != nil {
		return ErrAuthorityUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		c.origin+acpReviewerPermissionPath, bytes.NewReader(raw))
	if err != nil {
		return ErrAuthorityUnavailable
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "identity")
	req.Header.Set("Cache-Control", "no-store")
	res, err := c.http.Do(req)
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
	if res.Uncompressed || len(res.Header.Values("Content-Encoding")) != 0 {
		return ErrAuthorityUnavailable
	}
	contentTypes := res.Header.Values("Content-Type")
	cacheControls := res.Header.Values("Cache-Control")
	if len(contentTypes) != 1 || len(cacheControls) != 1 || cacheControls[0] != "no-store" {
		return ErrAuthorityUnavailable
	}
	media, _, err := mime.ParseMediaType(contentTypes[0])
	if err != nil || media != "application/json" {
		return ErrAuthorityUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, maxACPReviewerPermissionResponse+1))
	if err != nil || len(body) == 0 || len(body) > maxACPReviewerPermissionResponse || !utf8.Valid(body) {
		return ErrAuthorityUnavailable
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var receipt acpReviewerPermissionReceipt
	if err := decoder.Decode(&receipt); err != nil {
		return ErrAuthorityUnavailable
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return ErrAuthorityUnavailable
	}
	canonical, err := json.Marshal(receipt)
	if err != nil || !bytes.Equal(canonical, bytes.TrimSpace(body)) ||
		receipt.SchemaVersion != acpReviewerPermissionSchema || receipt.TenantID != c.tenant ||
		receipt.ActorID != requestPayload.ActorID || receipt.OperationID != requestPayload.OperationID ||
		receipt.ActionHash != requestPayload.ActionHash || receipt.Permission != requestPayload.Permission ||
		receipt.Challenge != requestPayload.Challenge || receipt.Status != "VERIFIED" || ctx.Err() != nil {
		return ErrAuthorityUnavailable
	}
	return nil
}
