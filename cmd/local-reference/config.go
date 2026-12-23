package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/avaargsh/EngageGuard/internal/acceptance/postgres"
	"github.com/avaargsh/EngageGuard/internal/admission"
	"github.com/avaargsh/EngageGuard/internal/approval"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

var errConfig = errors.New("invalid isolated local-reference configuration")
var localDatabase = regexp.MustCompile(`^guard_bound_ci_[0-9]+$`)
var restrictedRole = regexp.MustCompile(`^[a-z][a-z0-9_]{0,62}$`)

type credentialFiles struct {
	CertFile string `json:"cert_file"`
	KeyFile  string `json:"key_file"`
	CAFile   string `json:"ca_file"`
}
type endpointConfig struct {
	Origin string `json:"origin"`
	Peer   string `json:"peer"`
	credentialFiles
}
type listenerConfig struct {
	Address      string `json:"address"`
	ServerSPIFFE string `json:"server_spiffe"`
	credentialFiles
}
type roleConfig struct {
	Role    string `json:"role"`
	DSNFile string `json:"dsn_file"`
}
type principalConfig struct {
	Subject  string `json:"subject"`
	Actor    string `json:"actor"`
	Workload string `json:"workload"`
	SPIFFE   string `json:"spiffe"`
}
type localConfig struct {
	Schema                  string          `json:"schema"`
	Tenant                  string          `json:"tenant"`
	TrustDomain             string          `json:"trust_domain"`
	RuntimePrincipal        principalConfig `json:"runtime_principal"`
	ReviewerSPIFFE          string          `json:"reviewer_spiffe"`
	ReviewerActor           string          `json:"reviewer_actor"`
	ACPReviewerIssuerSPIFFE string          `json:"acp_reviewer_issuer_spiffe"`
	Writer                  roleConfig      `json:"writer"`
	Reader                  roleConfig      `json:"reader"`
	ApprovalWriter          roleConfig      `json:"approval_writer"`
	ApprovalReader          roleConfig      `json:"approval_reader"`
	Runtime                 endpointConfig  `json:"runtime"`
	Decision                endpointConfig  `json:"decision"`
	Execution               endpointConfig  `json:"runtime_execution"`
	ACPCapability           endpointConfig  `json:"acp_capability"`
	ACPReviewer             endpointConfig  `json:"acp_reviewer"`
	Admission               listenerConfig  `json:"admission"`
	ReviewEvidence          listenerConfig  `json:"review_evidence"`
	Approval                listenerConfig  `json:"approval"`
	Metrics                 *metricsConfig  `json:"metrics,omitempty"`
}

// Read bounded owner-private regular files using the same descriptor for
// validation and contents. Never load directory symlinks or disclose errors
// containing credential paths or connection strings.
func privateBytes(path string, limit int64) ([]byte, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, errConfig
	}
	dir, err := os.Lstat(filepath.Dir(path))
	if err != nil || !dir.IsDir() || dir.Mode().Perm()&0077 != 0 {
		return nil, errConfig
	}
	dstat, ok := dir.Sys().(*syscall.Stat_t)
	if !ok || dstat.Uid != uint32(os.Geteuid()) {
		return nil, errConfig
	}
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, errConfig
	}
	defer file.Close()
	stat, err := file.Stat()
	if err != nil || !stat.Mode().IsRegular() || stat.Mode().Perm() != 0600 || stat.Size() <= 0 || stat.Size() > limit {
		return nil, errConfig
	}
	owner, ok := stat.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) {
		return nil, errConfig
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || len(raw) == 0 || int64(len(raw)) > limit {
		return nil, errConfig
	}
	return raw, nil
}

func readConfig(path string) (localConfig, error) {
	var c localConfig
	raw, err := privateBytes(path, 64<<10)
	if err != nil {
		return c, err
	}
	if !uniqueJSONKeys(raw) {
		return c, errConfig
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&c) != nil || dec.Decode(new(any)) != io.EOF || c.Schema != "guard.local-reference.v1" || c.Tenant == "" || c.TrustDomain == "" || os.Geteuid() == 0 {
		return localConfig{}, errConfig
	}
	return c, nil
}

// encoding/json accepts duplicate and case-folded keys. An operator
// configuration must not quietly choose one of two credentials or bindings.
func uniqueJSONKeys(raw []byte) bool {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var walk func(int) bool
	walk = func(depth int) bool {
		if depth > 32 {
			return false
		}
		t, err := d.Token()
		if err != nil {
			return false
		}
		del, ok := t.(json.Delim)
		if !ok {
			return true
		}
		switch del {
		case '{':
			seen := map[string]bool{}
			for d.More() {
				k, e := d.Token()
				key, ok := k.(string)
				key = strings.ToLower(key)
				if e != nil || !ok || seen[key] {
					return false
				}
				seen[key] = true
				if !walk(depth + 1) {
					return false
				}
			}
			end, e := d.Token()
			return e == nil && end == json.Delim('}')
		case '[':
			for d.More() {
				if !walk(depth + 1) {
					return false
				}
			}
			end, e := d.Token()
			return e == nil && end == json.Delim(']')
		default:
			return false
		}
	}
	if !walk(0) {
		return false
	}
	_, err := d.Token()
	return err == io.EOF
}

func numericLoopback(address string) bool {
	host, p, err := net.SplitHostPort(address)
	v, e := strconv.Atoi(p)
	return err == nil && e == nil && host == "127.0.0.1" && v > 0 && v <= 65535 && strconv.Itoa(v) == p
}
func localHTTPS(origin string) bool {
	u, err := url.Parse(origin)
	return err == nil && u.Scheme == "https" && numericLoopback(u.Host) && u.User == nil && u.Opaque == "" && u.Path == "" && u.RawPath == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.String() == origin
}
func (f credentialFiles) load() (tls.Certificate, *x509.Certificate, *x509.CertPool, error) {
	var empty tls.Certificate
	cert, err := privateBytes(f.CertFile, 64<<10)
	if err != nil {
		return empty, nil, nil, err
	}
	key, err := privateBytes(f.KeyFile, 64<<10)
	if err != nil {
		return empty, nil, nil, err
	}
	defer clear(key)
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil {
		return empty, nil, nil, errConfig
	}
	raw, err := privateBytes(f.CAFile, 64<<10)
	if err != nil {
		return empty, nil, nil, err
	}
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return empty, nil, nil, errConfig
	}
	root, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !root.IsCA || root.KeyUsage&x509.KeyUsageCertSign == 0 {
		return empty, nil, nil, errConfig
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return pair, root, pool, nil
}
func (f endpointConfig) load() (tls.Certificate, *x509.CertPool, error) {
	if !localHTTPS(f.Origin) || f.Peer == "" {
		return tls.Certificate{}, nil, errConfig
	}
	cert, _, roots, err := f.credentialFiles.load()
	return cert, roots, err
}
func (f listenerConfig) load() (admission.LocalReferenceListener, error) {
	if !numericLoopback(f.Address) {
		return admission.LocalReferenceListener{}, errConfig
	}
	cert, root, _, err := f.credentialFiles.load()
	if err != nil {
		return admission.LocalReferenceListener{}, err
	}
	return admission.LocalReferenceListener{Address: f.Address, ServerSPIFFE: f.ServerSPIFFE, Certificate: cert, ClientCA: root}, nil
}

type localDBIdentity struct {
	Host, Database string
	Port           uint16
}

func (r roleConfig) open(ctx context.Context, prefix string) (*sql.DB, localDBIdentity, error) {
	var zero localDBIdentity
	if !restrictedRole.MatchString(r.Role) || !strings.HasPrefix(r.Role, prefix) {
		return nil, zero, errConfig
	}
	raw, err := privateBytes(r.DSNFile, 8192)
	if err != nil {
		return nil, zero, err
	}
	defer clear(raw)
	dsn := strings.TrimSuffix(string(raw), "\n")
	u, err := url.Parse(dsn)
	if err != nil || u.Scheme != "postgres" || !numericLoopback(u.Host) || u.User == nil || u.User.Username() != r.Role ||
		u.RawQuery != "sslmode=disable" || u.RawPath != "" || u.Fragment != "" || u.ForceQuery || u.Opaque != "" || !localDatabase.MatchString(strings.TrimPrefix(u.Path, "/")) {
		return nil, zero, errConfig
	}
	password, ok := u.User.Password()
	if !ok || password == "" {
		return nil, zero, errConfig
	}
	port, _ := strconv.Atoi(u.Port())
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.Host != "127.0.0.1" || cfg.Port != uint16(port) || cfg.Password != password || cfg.TLSConfig != nil || len(cfg.Fallbacks) != 0 || cfg.User != r.Role || cfg.Database != strings.TrimPrefix(u.Path, "/") {
		return nil, zero, errConfig
	}
	// Replace inherited session parameters rather than forwarding environment
	// or URL options into a security-sensitive catalog check.
	cfg.RuntimeParams = map[string]string{"search_path": "guard_bound"}
	cfg.ConnectTimeout = 5 * time.Second
	db := stdlib.OpenDB(*cfg)
	db.SetMaxOpenConns(4)
	db.SetMaxIdleConns(2)
	var safe bool
	if err := db.QueryRowContext(ctx, `SELECT session_user=$1 AND current_user=$1 AND current_database()=$2
 AND current_schema()='guard_bound' AND inet_server_addr()='127.0.0.1'::inet
 AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname=current_user AND rolcanlogin AND NOT (rolsuper OR rolcreaterole OR rolcreatedb OR rolbypassrls OR rolreplication))
 AND EXISTS (SELECT 1 FROM pg_namespace WHERE nspname='guard_bound' AND nspowner<>(SELECT oid FROM pg_roles WHERE rolname=current_user))`, r.Role, cfg.Database).Scan(&safe); err != nil || !safe {
		_ = db.Close()
		return nil, zero, errConfig
	}
	return db, localDBIdentity{cfg.Host, cfg.Database, cfg.Port}, nil
}

func (c localConfig) frontend(ctx context.Context) (*localSession, func(), error) {
	var closeFns []func()
	closeAll := func() {
		for i := len(closeFns) - 1; i >= 0; i-- {
			closeFns[i]()
		}
	}
	ok := false
	defer func() {
		if !ok {
			closeAll()
		}
	}()
	roles := []struct {
		r      roleConfig
		prefix string
	}{
		{c.Writer, "guard_bound_writer_"}, {c.Reader, "guard_bound_reader_"},
		{c.ApprovalWriter, "guard_metrics_approval_writer_"}, {c.ApprovalReader, "guard_metrics_approval_reader_"}}
	var dbs []*sql.DB
	var DB localDBIdentity
	seen := map[string]bool{}
	for _, item := range roles {
		if seen[item.r.Role] {
			return nil, nil, errConfig
		}
		seen[item.r.Role] = true
		db, identity, err := item.r.open(ctx, item.prefix)
		if err != nil {
			return nil, nil, err
		}
		closeFns = append(closeFns, func() { _ = db.Close() })
		if DB != (localDBIdentity{}) && DB != identity {
			return nil, nil, errConfig
		}
		DB = identity
		dbs = append(dbs, db)
	}
	writer, err := postgres.NewOriginalIdentityCandidateWriter(dbs[0], "guard_bound", c.Writer.Role, c.Reader.Role)
	if err != nil {
		return nil, nil, errConfig
	}
	reader, err := postgres.NewOriginalIdentityCandidateReader(dbs[1], "guard_bound", c.Writer.Role, c.Reader.Role)
	if err != nil {
		return nil, nil, errConfig
	}
	if err = approval.VerifyApprovalRoleSeparation(ctx, dbs[2], "guard_bound", c.ApprovalWriter.Role, c.ApprovalReader.Role); err != nil {
		return nil, nil, errConfig
	}
	reviewWriter, err := approval.NewPostgres(dbs[2], "guard_bound")
	if err != nil {
		return nil, nil, errConfig
	}
	reviewReader, err := approval.NewPostgres(dbs[3], "guard_bound")
	if err != nil {
		return nil, nil, errConfig
	}
	rtCert, rtRoots, err := c.Runtime.load()
	if err != nil {
		return nil, nil, err
	}
	rt, err := admission.NewRuntimeRunSafetyClient(c.Runtime.Origin, c.Runtime.Peer, c.Tenant, rtRoots, rtCert)
	if err != nil {
		return nil, nil, errConfig
	}
	closeFns = append(closeFns, rt.CloseIdleConnections)
	dCert, dRoots, err := c.Decision.load()
	if err != nil {
		return nil, nil, err
	}
	d, err := admission.NewDecisionPlanClient(c.Decision.Origin, c.Decision.Peer, c.Tenant, dRoots, dCert)
	if err != nil {
		return nil, nil, errConfig
	}
	closeFns = append(closeFns, d.CloseIdleConnections)
	eCert, eRoots, err := c.Execution.load()
	if err != nil {
		return nil, nil, err
	}
	e, err := admission.NewRuntimeGuardExecutionAuthorityClient(c.Execution.Origin, c.Execution.Peer, c.Tenant, eRoots, eCert)
	if err != nil {
		return nil, nil, errConfig
	}
	closeFns = append(closeFns, e.CloseIdleConnections)
	aCert, aRoots, err := c.ACPCapability.load()
	if err != nil {
		return nil, nil, err
	}
	a, err := admission.NewACPCapabilityClient(c.ACPCapability.Origin, c.ACPCapability.Peer, c.Tenant, aRoots, aCert)
	if err != nil {
		return nil, nil, errConfig
	}
	closeFns = append(closeFns, a.CloseIdleConnections)
	rCert, rRoots, err := c.ACPReviewer.load()
	if err != nil {
		return nil, nil, err
	}
	r, err := admission.NewACPReviewerClient(c.ACPReviewer.Origin, c.ACPReviewer.Peer, c.Tenant, rRoots, rCert)
	if err != nil {
		return nil, nil, errConfig
	}
	closeFns = append(closeFns, r.CloseIdleConnections)
	verifier, err := admission.NewComposedRunVerifier(rt, d, a, e)
	if err != nil {
		return nil, nil, errConfig
	}
	admit, err := c.Admission.load()
	if err != nil {
		return nil, nil, err
	}
	evidence, err := c.ReviewEvidence.load()
	if err != nil {
		return nil, nil, err
	}
	review, err := c.Approval.load()
	if err != nil {
		return nil, nil, err
	}
	f, err := admission.NewLocalReferenceFrontend(admission.LocalReferenceFrontendConfig{
		Tenant: c.Tenant, TrustDomain: c.TrustDomain, RuntimeSPIFFE: c.RuntimePrincipal.SPIFFE, ACPReviewerSPIFFE: c.ACPReviewerIssuerSPIFFE,
		RuntimePrincipal: admission.Principal{TenantID: c.Tenant, SubjectID: c.RuntimePrincipal.Subject, ActorID: c.RuntimePrincipal.Actor, WorkloadID: c.RuntimePrincipal.Workload, ServiceID: "agent-runtime"},
		ReviewerSPIFFE:   c.ReviewerSPIFFE, ReviewerActor: c.ReviewerActor, Writer: writer, Reader: reader, ApprovalWriter: reviewWriter, Verifier: verifier, ReviewerAccess: r,
		Admission: admit, ReviewEvidence: evidence, Approval: review,
	})
	if err != nil {
		return nil, nil, errConfig
	}
	ok = true
	return &localSession{front: f, database: DB, approvalReader: reviewReader}, closeAll, nil
}
