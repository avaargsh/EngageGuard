package admission

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/avaargsh/EngageGuard/internal/acceptance/postgres"
	"github.com/avaargsh/EngageGuard/internal/action"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// The external controller must provision the candidate ledger exactly once
// and keep it, the original client credential and the receipt file across
// verified/revoked invocations. No admin credentials reach this driver.
type composedBoundFixture struct {
	WriterDSN, ReaderDSN, Schema, WriterRole, ReaderRole string
	ClientCA, ClientCert, ClientKey                      string
	Metrics                                              *metricsPermitFixture `json:",omitempty"`
	LiteralGuardBin                                      string                `json:",omitempty"`
	LiteralGuardFull                                     bool                  `json:",omitempty"`
}

func readComposedBoundFixture(t *testing.T, path string) composedBoundFixture {
	t.Helper()
	var fixture composedBoundFixture
	info, err := os.Lstat(path)
	if err != nil || !filepath.IsAbs(path) || !info.Mode().IsRegular() ||
		info.Mode().Perm() != 0600 || info.Size() > 16384 {
		t.Fatal("invalid private composed admission fixture")
	}
	raw, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(raw, &fixture) != nil {
		t.Fatal("composed admission fixture unavailable")
	}
	return fixture
}

func openComposedBoundPool(t *testing.T, ctx context.Context, dsn, role, schema string) (*sql.DB, string) {
	t.Helper()
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.Host != "127.0.0.1" || cfg.TLSConfig != nil || len(cfg.Fallbacks) != 0 ||
		cfg.User != role || !strings.HasPrefix(cfg.Database, "guard_bound_ci_") ||
		schema != "guard_bound" {
		t.Fatal("composed admission requires restricted isolated database")
	}
	cfg.RuntimeParams["search_path"] = schema
	pool := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { _ = pool.Close() })
	var session, current, database string
	if err := pool.QueryRowContext(ctx, "SELECT session_user,current_user,current_database()").Scan(&session, &current, &database); err != nil ||
		session != role || current != role || database != cfg.Database {
		t.Fatal("independent database LOGIN not established")
	}
	return pool, database
}

// The real composed verifier is passed directly to the bound HTTP handler.
// The incoming Runtime certificate and its mapping are test fixtures, not
// a deployment identity registry. External authority clients remain real.
func qualifyLiveComposedBoundAdmission(t *testing.T, verifier *ComposedRunVerifier, principal Principal, submission action.ActionSubmission, phase, configPath string) {
	t.Helper()
	cfg := readComposedBoundFixture(t, configPath)
	timeout := 45 * time.Second
	if cfg.Metrics != nil {
		timeout = 100 * time.Second
		if os.Getenv("GUARD_EXTERNAL_KNOWN_READ") == "1" {
			timeout = 160 * time.Second // test coordination only; no authority TTL change
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	if cfg.WriterRole == cfg.ReaderRole || !strings.HasPrefix(cfg.WriterRole, "guard_bound_writer_") ||
		!strings.HasPrefix(cfg.ReaderRole, "guard_bound_reader_") {
		t.Fatal("independent dedicated writer and reader roles required")
	}
	writer, writerDB := openComposedBoundPool(t, ctx, cfg.WriterDSN, cfg.WriterRole, cfg.Schema)
	reader, readerDB := openComposedBoundPool(t, ctx, cfg.ReaderDSN, cfg.ReaderRole, cfg.Schema)
	if writerDB != readerDB {
		t.Fatal("writer and reader must share the same durable ledger")
	}
	adapter, err := postgres.NewOriginalIdentityCandidateWriter(writer, cfg.Schema, cfg.WriterRole, cfg.ReaderRole)
	if err != nil {
		t.Fatal(err)
	}
	source, err := postgres.NewOriginalIdentityCandidateReader(reader, cfg.Schema, cfg.WriterRole, cfg.ReaderRole)
	if err != nil {
		t.Fatal(err)
	}
	caPEM, err := os.ReadFile(cfg.ClientCA)
	block, rest := pem.Decode(caPEM)
	if err != nil || block == nil || block.Type != "CERTIFICATE" || len(strings.TrimSpace(string(rest))) != 0 {
		t.Fatal("exactly one incoming Runtime CA required")
	}
	clientCA, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !clientCA.IsCA {
		t.Fatal("invalid incoming Runtime CA")
	}
	clientRoots := x509.NewCertPool()
	clientRoots.AddCert(clientCA)
	clientCert, err := tls.LoadX509KeyPair(cfg.ClientCert, cfg.ClientKey)
	if err != nil {
		t.Fatal("incoming Runtime credential unavailable")
	}
	resolver, err := NewSPIFFEMTLSResolver("platform.example", map[string]Principal{runtimeSPIFFE: principal}, clientCA)
	if err != nil {
		t.Fatal(err)
	}
	serverCA, serverKey, roots := newTestTransportCA(t)
	serverCert := newTestTLSLeaf(t, serverCA, serverKey, false, "")
	bridge := os.Getenv("GUARD_COMPOSED_RUNTIME_BRIDGE_DIR")
	var dropped atomic.Bool
	var handler http.Handler = newBoundAdmissionCandidateHandler(resolver, verifier, adapter)
	if bridge != "" {
		// Only the isolated test listener gets a pinned server SPIFFE URI.
		// Drop the first real committed 201 before writing any HTTP response.
		leaf, err := x509.ParseCertificate(serverCert.Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		peer, err := url.Parse("spiffe://platform.example/ns/guard/sa/admission")
		if err != nil {
			t.Fatal(err)
		}
		leaf.URIs = []*url.URL{peer}
		der, err := x509.CreateCertificate(rand.Reader, leaf, serverCA, leaf.PublicKey, serverKey)
		if err != nil {
			t.Fatal(err)
		}
		serverCert.Certificate[0] = der
		if phase == "verified" {
			next := handler
			handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				began := time.Now()
				if os.Getenv("GUARD_EXTERNAL_KNOWN_READ") == "1" {
					t.Log("actual Guard admission HTTP request started")
				}
				buf := httptest.NewRecorder()
				next.ServeHTTP(buf, r)
				if os.Getenv("GUARD_EXTERNAL_KNOWN_READ") == "1" {
					t.Logf("actual Guard admission HTTP status=%d elapsed=%s", buf.Code, time.Since(began))
				}

				if buf.Code == http.StatusCreated && dropped.CompareAndSwap(false, true) {
					panic(http.ErrAbortHandler)
				}
				for k, vs := range buf.Header() {
					for _, v := range vs {
						w.Header().Add(k, v)
					}
				}
				w.WriteHeader(buf.Code)
				_, _ = w.Write(buf.Body.Bytes())
			})
		}
	}
	// Always store the same concrete wrapper type in the atomic slot.
	type localResultHandler struct{ h http.Handler }
	var resultSlot atomic.Pointer[localResultHandler]
	next := handler
	handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, LocalKnownReadResultPath) {
			if result := resultSlot.Load(); result != nil {
				result.h.ServeHTTP(w, r)
				return
			}
			http.NotFound(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
	server, err := newVerifiedGuardMTLSHTTPServer("127.0.0.1:0", handler, serverCert, clientRoots)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.ServeTLS(listener, "", "") }()
	t.Cleanup(func() {
		_ = server.Close()
		if err := <-done; !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("bound authority listener: %v", err)
		}
	})
	transport := &http.Transport{TLSClientConfig: &tls.Config{
		RootCAs: roots, Certificates: []tls.Certificate{clientCert}, MinVersion: tls.VersionTLS13,
	}}
	defer transport.CloseIdleConnections()
	var literal *literalGuardTakeover
	if cfg.LiteralGuardBin != "" && phase == "verified" {
		if os.Getenv("GUARD_EXTERNAL_KNOWN_READ") != "1" {
			t.Fatal("literal Guard requires known read")
		}
		literal = &literalGuardTakeover{cfg: cfg, principal: principal, address: listener.Addr().String(), admissionCert: serverCert, runtimeCA: clientCA,
			stopOriginal: func() {
				if e := server.Close(); e != nil {
					t.Fatal(e)
				}
				transport.CloseIdleConnections()
			}}
		if cfg.LiteralGuardFull {
			literal.front = newLiteralGuardFront(t, ctx, literal)
			literal.stopOriginal = literal.front.stop
		}
	}
	client := &http.Client{Transport: transport, Timeout: 15 * time.Second}
	body, err := json.Marshal(submission)
	if err != nil {
		t.Fatal(err)
	}
	key := "composed-original-key"
	if bridge != "" {
		turn := os.Getenv("GUARD_COMPOSED_TURN_ID")
		if !filepath.IsAbs(bridge) || !canonicalSafetyRunID.MatchString(turn) {
			t.Fatal("invalid Runtime bridge scope")
		}
		h := sha256.Sum256([]byte("runtime/decision-step/v1\x00" + submission.RunID + "\x00" + turn + "\x00" + submission.StepID))
		key = "decision-step-" + hex.EncodeToString(h[:])
	}
	request := func(raw []byte, idempotencyKey string, want int) string {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+listener.Addr().String()+"/v1/action-submissions", strings.NewReader(string(raw)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", idempotencyKey)
		req.Header.Set("X-Tenant-ID", "forged")
		req.Header.Set("X-Actor-ID", "forged")
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		data, err := io.ReadAll(io.LimitReader(res.Body, 4096))
		if err != nil || res.StatusCode != want || res.TLS == nil || res.TLS.Version != tls.VersionTLS13 {
			t.Fatalf("bound authority response status=%d want=%d body=%s err=%v", res.StatusCode, want, data, err)
		}
		if want != http.StatusCreated && want != http.StatusOK {
			return ""
		}
		var receipt map[string]string
		if json.Unmarshal(data, &receipt) != nil || len(receipt) != 2 || receipt["status"] != "ACCEPTED" ||
			!acceptedOperationID(receipt["operation_id"]) {
			t.Fatal("invalid accepted receipt")
		}
		return receipt["operation_id"]
	}
	pin := sha256.Sum256(clientCA.Raw)
	digest, err := action.SubmissionDigest(body)
	if err != nil {
		t.Fatal(err)
	}
	wantIdentity := postgres.OriginalRuntimeIdentity{
		SchemaVersion: "guard.original-runtime-identity.v1", TenantID: principal.TenantID,
		SubjectID: principal.SubjectID, ActorID: principal.ActorID, WorkloadID: principal.WorkloadID,
		ServiceID: principal.ServiceID, SPIFFEID: runtimeSPIFFE, TrustRootSHA256: hex.EncodeToString(pin[:]),
	}
	verify := func(id string) {
		t.Helper()
		got, identity, err := source.ReadOriginalIdentity(ctx, principal.TenantID, id)
		if err != nil || got.Operation.OperationID != id || got.Operation.TenantID != principal.TenantID ||
			got.Operation.SubmissionKey != key || got.Operation.SubmissionDigest != digest ||
			got.Operation.Status != "ACCEPTED" || string(got.Raw) != string(body) || identity != wantIdentity {
			t.Fatal("attested reader failed exact original identity recovery")
		}
		var ops, snapshots, identities int
		if err := reader.QueryRowContext(ctx, `SELECT
			(SELECT count(*) FROM guard_action_operations),
			(SELECT count(*) FROM guard_accepted_submission_snapshots),
			(SELECT count(*) FROM guard_original_runtime_identities)`).Scan(&ops, &snapshots, &identities); err != nil ||
			ops != 1 || snapshots != 1 || identities != 1 {
			t.Fatalf("unexpected reader-visible ledger counts: %d %d %d %v", ops, snapshots, identities, err)
		}
	}
	receiptPath := configPath + ".operation"
	switch phase {
	case "verified":
		var id string
		if bridge != "" {
			// Send only test listener coordinates and the immutable selector.
			// Runtime keeps its own database handle and Decision credential.
			// The independently read Guard ledger, not this marker, is proof.
			offer := struct {
				Origin       string
				CA           string
				Submission   json.RawMessage
				LiteralFront bool
			}{"https://" + listener.Addr().String(), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverCA.Raw})), body, cfg.LiteralGuardFull}
			encoded, err := json.Marshal(offer)
			if err != nil {
				t.Fatal(err)
			}
			tmp := filepath.Join(bridge, "guard-submission-offer.tmp")
			if err := os.WriteFile(tmp, encoded, 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(tmp, filepath.Join(bridge, "guard-submission-offer")); err != nil {
				t.Fatal(err)
			}
			ready := filepath.Join(bridge, "runtime-guard-linked")
			for ctx.Err() == nil {
				raw, err := os.ReadFile(ready)
				if err == nil {
					id = string(raw)
					break
				}
				if !os.IsNotExist(err) {
					t.Fatal(err)
				}
				time.Sleep(50 * time.Millisecond)
			}
			if !acceptedOperationID(id) || (!cfg.LiteralGuardFull && !dropped.Load()) {
				t.Fatal("Runtime did not recover actual committed Guard acceptance")
			}
			t.Logf("GUARD_RUNTIME_SUBMISSION_LINK_PASS run=%s operation=%s exact_key=%s real_ack_loss=%t literal_front=%t", submission.RunID, id, key, dropped.Load(), cfg.LiteralGuardFull)
		} else {
			id = request(body, key, http.StatusCreated)
		}
		if replay := request(body, key, http.StatusOK); replay != id {
			t.Fatal("same-key replay changed operation")
		}
		bad := submission
		bad.PlanHash = strings.Repeat("f", 64)
		if bad.PlanHash == submission.PlanHash {
			bad.PlanHash = strings.Repeat("e", 64)
		}
		badBody, err := json.Marshal(bad)
		if err != nil {
			t.Fatal(err)
		}
		request(badBody, "forged-plan-key", http.StatusForbidden)
		verify(id)
		qualifyOriginalIdentityReviewSource(t, ctx, source, resolver, clientCA, verifier, principal, submission, id, phase)
		if cfg.Metrics != nil {
			qualifySameRunMetricsPermit(t, ctx, cfg, source, resolver, verifier, principal, id, clientCA, func(h http.Handler) { resultSlot.Store(&localResultHandler{h}) }, literal)
		}
		file, err := os.OpenFile(receiptPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal("cannot publish unique original operation receipt")
		}
		_, writeErr := file.WriteString(id)
		closeErr := file.Close()
		if writeErr != nil || closeErr != nil {
			t.Fatal("cannot persist original operation selector")
		}
		t.Logf("GUARD_LIVE_BOUND_AUTHORITY_CANDIDATE_PASS phase=verified run=%s operation=%s tls=real verifier=live records=1 principal=fixture production=false", submission.RunID, id)
	case "revoked":
		raw, err := os.ReadFile(receiptPath)
		id := string(raw)
		if err != nil || !acceptedOperationID(id) {
			t.Fatal("missing original verified-phase operation")
		}
		verify(id)
		request(body, key, http.StatusForbidden)
		request(body, "revoked-fresh-key", http.StatusForbidden)
		verify(id)
		qualifyOriginalIdentityReviewSource(t, ctx, source, resolver, clientCA, verifier, principal, submission, id, phase)
		t.Logf("GUARD_LIVE_BOUND_AUTHORITY_CANDIDATE_PASS phase=revoked run=%s operation=%s replay=denied fresh=denied original_preserved=true records=1 production=false", submission.RunID, id)
	default:
		t.Fatal("bound admission phase must be verified or revoked")
	}
}

func acceptedOperationID(id string) bool {
	return canonicalSafetyRunID.MatchString(id)
}

// Only the remaining ActionRequest fields are synthetic. The accepted source,
// original Actor/Workload, configured binding, Run/Attempt/Turn and four
// live authority checks are the same as the bound admission test above.
func qualifyOriginalIdentityReviewSource(t *testing.T, ctx context.Context, reader *postgres.OriginalIdentityCandidateReader, resolver *SPIFFEMTLSResolver, clientCA *x509.Certificate, verifier *ComposedRunVerifier, principal Principal, submission action.ActionSubmission, operation, phase string) {
	t.Helper()
	source, err := newOriginalIdentityReviewActionSource(reader, resolver, verifier)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := source.ReadAcceptedSubmission(ctx, principal.TenantID, operation)
	if err != nil || accepted.Operation.OperationID != operation {
		t.Fatalf("attested review source read failed: %v", err)
	}
	expectDenied := func(candidate *originalIdentityReviewActionSource, input postgres.AcceptedSubmission) {
		t.Helper()
		got, err := candidate.ResolveReviewAction(ctx, input)
		if !errors.Is(err, ErrForbidden) || got.OperationID != "" {
			t.Fatalf("expected fail-closed review denial: %v", err)
		}
	}
	switch phase {
	case "verified":
		expectedSubject := os.Getenv("GUARD_COMPOSED_EXPECTED_ACP_SUBJECT")
		expectedActor := os.Getenv("GUARD_COMPOSED_EXPECTED_ACP_ACTOR")
		if expectedSubject == "" || expectedActor == "" || expectedSubject == principal.SubjectID || expectedActor == principal.ActorID {
			t.Fatal("ACP admission and Runtime transport identities must be independent")
		}
		run, err := verifier.run.GetRunSafetySnapshot(ctx, principal.TenantID, submission.RunID)
		if err != nil {
			t.Fatal(err)
		}
		client, ok := verifier.capability.(*ACPCapabilityClient)
		if !ok {
			t.Fatal("expected the actual pinned ACP capability client")
		}
		observed, err := client.observeBoundReviewCapabilityAccess(ctx, principal, run, submission)
		if err != nil {
			t.Fatalf("independent live ACP observation: %v", err)
		}
		if observed.SubjectID != expectedSubject {
			t.Fatal("ACP review receipt did not bind the accepted admission subject")
		}
		// Independent test oracle for the exact operator-provisioned release tuple.
		expectedBinding := sha256.Sum256([]byte(`{"schema_version":"acp.tool-binding.v1","capability_id":"sre.metrics.read","capability_version":"1.0.0","tool_id":"fixture-sre.metrics.read","tool_version":"1.0.0","audience":"fixture-sre-executor"}`))
		expectedBindingDigest := hex.EncodeToString(expectedBinding[:])
		const expectedAudience = "fixture-sre-executor"
		if observed.ToolBindingDigest != expectedBindingDigest || observed.Audience != expectedAudience || observed.ToolBindingDigest == observed.ContractSHA256 {
			t.Fatal("ACP review receipt did not bind the independent release tool tuple")
		}
		v2, err := client.observeReviewCapabilityAccess(ctx, principal, run, submission)
		if err != nil || v2.SubjectID != observed.SubjectID || v2.ContractSHA256 != observed.ContractSHA256 ||
			v2.PolicyRevision != observed.PolicyRevision || v2.ToolBindingDigest != "" || v2.Audience != "" {
			t.Fatalf("legacy v2 subject-only contract changed: %v", err)
		}
		legacy, err := client.observeCapabilityAccess(ctx, principal, run, submission)
		if err != nil || legacy.SubjectID != "" || legacy.ToolBindingDigest != "" || legacy.Audience != "" || legacy.ContractSHA256 != observed.ContractSHA256 || legacy.PolicyRevision != observed.PolicyRevision {
			t.Fatalf("legacy ACP receipt must remain subject-free: %v", err)
		}
		expected := action.ActionRequest{
			SchemaVersion:     "action-request.v1",
			TenantID:          principal.TenantID,
			SubjectID:         expectedSubject,
			ActorID:           principal.ActorID,
			WorkloadID:        principal.WorkloadID,
			AgentID:           run.AgentID,
			RunID:             submission.RunID,
			DecisionID:        submission.DecisionID,
			PlanID:            submission.PlanID,
			PlanHash:          submission.PlanHash,
			StepID:            submission.StepID,
			OperationID:       operation,
			Capability:        action.ActionCapabilityRef{ID: submission.Capability.ID, Version: submission.Capability.Version, ContractSHA256: observed.ContractSHA256},
			ResourceRef:       submission.ResourceRef,
			Arguments:         submission.Arguments,
			ToolBindingDigest: expectedBindingDigest,
			PolicyVersion:     observed.PolicyRevision,
			Audience:          expectedAudience,
		}
		hash, err := action.ActionHash(expected)
		if err != nil {
			t.Fatal(err)
		}
		got, err := source.ResolveReviewAction(ctx, accepted)
		if err != nil || got.Capability.ContractSHA256 != observed.ContractSHA256 ||
			got.PolicyVersion != observed.PolicyRevision || got.SubjectID != expectedSubject ||
			got.ActorID != principal.ActorID || got.WorkloadID != principal.WorkloadID || got.ToolBindingDigest != expectedBindingDigest ||
			got.Audience != expectedAudience || !action.ApprovalMatchesActionHash(hash, got) {
			t.Fatalf("original review action not bound to exact expected hash: %v", err)
		}
		evidence, err := NewReviewerActionEvidenceResolver(source, source)
		if err != nil {
			t.Fatal(err)
		}
		q := ReviewerActionEvidenceRequest{
			SchemaVersion:   ReviewerActionEvidenceSchema,
			RequestID:       "22222222-2222-4222-8222-222222222222",
			Challenge:       strings.Repeat("d", 32),
			IssuerPrincipal: "issuer-fixture",
			Intent: ReviewerActionEvidenceIntent{
				TenantID:       principal.TenantID,
				ProjectID:      "project-fixture",
				PrincipalID:    "reviewer-fixture",
				ClientID:       "client-fixture",
				OperationID:    operation,
				ActionHash:     hash,
				Permission:     "approval.decide",
				PolicyRevision: observed.PolicyRevision,
				Command:        "issue",
				ExpiresAt:      time.Now().UTC().Add(time.Minute),
			},
		}
		receipt, err := evidence.ResolveReviewerActionEvidence(ctx, q)
		if err != nil || receipt.Status != "VERIFIED" || receipt.Request != q {
			t.Fatalf("review evidence did not independently reconstruct original action twice: %v", err)
		}
		wrongPolicy := q
		wrongPolicy.Intent.PolicyRevision = "review-wrong-policy"
		if wrongPolicy.Intent.PolicyRevision == observed.PolicyRevision {
			wrongPolicy.Intent.PolicyRevision = "review-wrong-policy-2"
		}
		if _, err := evidence.ResolveReviewerActionEvidence(ctx, wrongPolicy); !errors.Is(err, ErrReviewerActionEvidenceDenied) {
			t.Fatalf("same hash with wrong policy was not denied: %v", err)
		}
		bad := accepted
		bad.Raw = append(append([]byte(nil), accepted.Raw...), ' ')
		expectDenied(source, bad)
		bad = accepted
		bad.Operation.SubmissionKey = "forged-key"
		expectDenied(source, bad)
		bad = accepted
		bad.Operation.TenantID = "foreign-review-tenant"
		expectDenied(source, bad)
		bad = accepted
		bad.Operation.OperationID = "99999999-9999-4999-8999-999999999999"
		expectDenied(source, bad)
		if _, err := source.ReadAcceptedSubmission(ctx, principal.TenantID, bad.Operation.OperationID); !errors.Is(err, postgres.ErrSnapshotMissing) {
			t.Fatalf("missing source did not fail closed: %v", err)
		}
		for _, field := range []string{"actor", "workload", "transport_subject", "root"} {
			changed := principal
			root := clientCA
			switch field {
			case "actor":
				changed.ActorID = "changed-review-actor"
			case "workload":
				changed.WorkloadID = "changed-review-workload"
			case "transport_subject":
				changed.SubjectID = "changed-review-subject"
			case "root":
				root, _, _ = newTestTransportCA(t)
			}
			rebound, err := NewSPIFFEMTLSResolver("platform.example", map[string]Principal{runtimeSPIFFE: changed}, root)
			if err != nil {
				t.Fatal(err)
			}
			candidate, err := newOriginalIdentityReviewActionSource(reader, rebound, verifier)
			if err != nil {
				t.Fatal(err)
			}
			expectDenied(candidate, accepted)
		}
		if _, err := newOriginalIdentityReviewActionSource(reader, resolver, nil); !errors.Is(err, ErrAuthorityUnavailable) {
			t.Fatal("missing live authority verifier must not construct an action source")
		}
		verifyOnly, err := NewComposedRunVerifier(verifier.run, verifier.decision, &testCapabilityAuthority{}, verifier.execution)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := newOriginalIdentityReviewActionSource(reader, resolver, verifyOnly); !errors.Is(err, ErrAuthorityUnavailable) {
			t.Fatal("error-only capability authority must not resolve review")
		}
		// The independent unknown lane runs the five synthetic drift
		// cases. Do not exhaust the real, short-lived evidence budget by
		// rerunning those same fixture-only cases before the normal read.
		// Actual live reviewer, wrong-leaf, permit and revoked-source
		// checks still run on the positive lane.
		if os.Getenv("GUARD_EXTERNAL_KNOWN_READ") != "1" {
			qualifyReviewCapabilityDrift(t, ctx, reader, resolver, verifier, principal, submission, accepted, run, observed)
		}
		t.Logf("GUARD_ORIGINAL_REVIEW_SOURCE_CANDIDATE_PASS phase=verified run=%s operation=%s identity=attested authority=live acp_full_release_binding=live distinct_transport=true candidate_route=fixture_only residual_callback=absent executor=not_verified evidence=verified mismatches=denied wrong_policy=denied production=false", submission.RunID, operation)
	case "revoked":
		expectDenied(source, accepted)
		again, err := source.ReadAcceptedSubmission(ctx, principal.TenantID, operation)
		if err != nil || again.Operation != accepted.Operation || string(again.Raw) != string(accepted.Raw) {
			t.Fatal("revocation changed historical accepted evidence")
		}
		t.Logf("GUARD_ORIGINAL_REVIEW_SOURCE_CANDIDATE_PASS phase=revoked run=%s operation=%s resolution=denied historical_read=preserved residual_callback=absent production=false", submission.RunID, operation)
	default:
		t.Fatal("unexpected review source phase")
	}
}

// Inject valid, scope-bound synthetic receipt drift over a separate real mTLS
// transport. This proves comparison across the two review checks, NOT a
// mutation of ACP's actual release or policy ledger. Runtime, Decision and the
// accepted original identity stay live and unchanged.
func qualifyReviewCapabilityDrift(t *testing.T, ctx context.Context, reader *postgres.OriginalIdentityCandidateReader, resolver *SPIFFEMTLSResolver, verifier *ComposedRunVerifier, principal Principal, submission action.ActionSubmission, accepted postgres.AcceptedSubmission, run RunSafetySnapshot, observed acpCapabilityObservation) {
	t.Helper()
	for _, field := range []string{"contract", "policy", "subject", "tool_binding", "audience"} {
		t.Run("acp_"+field+"_drift", func(t *testing.T) {
			first := capabilityReceiptFixture{
				SchemaVersion: acpBoundReviewCapabilitySchema, RunID: run.RunID,
				AgentID: run.AgentID, AgentReleaseID: run.AgentReleaseID, SessionID: run.SessionID,
				CapabilityID: submission.Capability.ID, CapabilityVersion: submission.Capability.Version,
				ContractSHA256: observed.ContractSHA256, PolicyRevision: observed.PolicyRevision,
				ResourceRef: submission.ResourceRef, Status: "VERIFIED", SubjectID: observed.SubjectID,
				ToolBindingDigest: observed.ToolBindingDigest, Audience: observed.Audience,
			}
			second := first
			switch field {
			case "contract":
				second.ContractSHA256 = strings.Repeat("f", 64)
				if second.ContractSHA256 == first.ContractSHA256 {
					second.ContractSHA256 = strings.Repeat("e", 64)
				}
			case "policy":
				second.PolicyRevision = "review-drift-policy"
				if second.PolicyRevision == first.PolicyRevision {
					second.PolicyRevision = "review-drift-policy-2"
				}
			case "subject":
				second.SubjectID = "review-drift-subject"
				if second.SubjectID == first.SubjectID {
					second.SubjectID = "review-drift-subject-2"
				}
			case "tool_binding":
				second.ToolBindingDigest = strings.Repeat("a", 64)
				if second.ToolBindingDigest == first.ToolBindingDigest {
					second.ToolBindingDigest = strings.Repeat("b", 64)
				}
			case "audience":
				second.Audience = "review-drift-audience"
				if second.Audience == first.Audience {
					second.Audience = "review-drift-audience-2"
				}
			}
			serverCert, roots := safetyServerCert(t, testACPPeer)
			ca, signer, clientRoots := newTestTransportCA(t)
			clientCert := newTestTLSLeaf(t, ca, signer, true, testGuardPeer)
			var wireCalls atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != acpBoundReviewCapabilityPath {
					http.Error(w, "unexpected route", http.StatusNotFound)
					return
				}
				reply := first
				if wireCalls.Add(1) == 2 {
					reply = second
				}
				raw, err := json.Marshal(reply)
				if err != nil {
					http.Error(w, "invalid fixture", http.StatusInternalServerError)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				_, _ = w.Write(raw)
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
			composed, err := NewComposedRunVerifier(verifier.run, verifier.decision, client, verifier.execution)
			if err != nil {
				t.Fatal(err)
			}
			source, err := newOriginalIdentityReviewActionSource(reader, resolver, composed)
			if err != nil {
				t.Fatal(err)
			}
			got, err := source.ResolveReviewAction(ctx, accepted)
			if !errors.Is(err, ErrForbidden) || got.OperationID != "" || wireCalls.Load() != 2 {
				t.Fatalf("valid %s drift was not denied after two ACP reads: err=%v wire=%d", field, err, wireCalls.Load())
			}
			got, err = source.ResolveReviewAction(ctx, accepted)
			if err != nil || got.OperationID != accepted.Operation.OperationID ||
				got.Capability.ContractSHA256 != observed.ContractSHA256 || got.PolicyVersion != observed.PolicyRevision || got.SubjectID != observed.SubjectID ||
				got.ToolBindingDigest != observed.ToolBindingDigest || got.Audience != observed.Audience || wireCalls.Load() != 4 {
				t.Fatalf("stable ACP receipt did not recover after %s drift: err=%v wire=%d", field, err, wireCalls.Load())
			}
			t.Logf("GUARD_REVIEW_ACP_DRIFT_CANDIDATE_PASS field=%s fixture=mtls reads=2 denied=true restored=true production=false", field)
		})
	}
}
