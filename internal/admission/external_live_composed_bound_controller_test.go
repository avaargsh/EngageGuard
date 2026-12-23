package admission

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// This controller owns the disposable database lifecycle. Restricted DSNs
// and stable Runtime test credentials (and explicitly enabled metrics test
// roles) cross the fixture boundary; the Guard bootstrap admin DSN never does.
// All fixture processes are trusted local test code, not a production isolation boundary.
func TestExternalLiveBoundAdmissionController(t *testing.T) {
	if os.Getenv("GUARD_EXTERNAL_BOUND_CONTROLLER") != "1" {
		t.Skip("source-pinned bound admission orchestration only")
	}
	workdir := os.Getenv("GUARD_BOUND_ORCHESTRATION_WORKDIR")
	script := os.Getenv("GUARD_BOUND_ORCHESTRATION_SCRIPT")
	if !filepath.IsAbs(workdir) || !filepath.IsAbs(script) || filepath.Base(script) != "test-real-oidc-admission.sh" {
		t.Fatal("absolute source-pinned orchestration paths required")
	}
	if os.Getenv("GUARD_PG_DSN") == "" {
		t.Fatal("disposable Guard bootstrap database required")
	}
	schema, writerRole, readerRole, admin, _, _, writerConfig, readerConfig := isolatedBoundAdmissionPostgresWithConfigs(t)
	asDSN := func(cfg *pgx.ConnConfig) string {
		t.Helper()
		if cfg == nil || cfg.Host != "127.0.0.1" || cfg.TLSConfig != nil || len(cfg.Fallbacks) != 0 ||
			!strings.HasPrefix(cfg.Database, "guard_bound_ci_") {
			t.Fatal("restricted loopback Guard database configuration required")
		}
		u := url.URL{Scheme: "postgres", User: url.UserPassword(cfg.User, cfg.Password),
			Host: net.JoinHostPort(cfg.Host, strconv.Itoa(int(cfg.Port))), Path: "/" + cfg.Database,
			RawQuery: "sslmode=disable"}
		return u.String()
	}
	dir := t.TempDir()
	ca, signer, _ := newTestTransportCA(t)
	client := newTestTLSLeaf(t, ca, signer, true, runtimeSPIFFE)
	config := composedBoundFixture{
		WriterDSN: asDSN(writerConfig), ReaderDSN: asDSN(readerConfig),
		Schema: schema, WriterRole: writerRole, ReaderRole: readerRole,
		ClientCA: filepath.Join(dir, "runtime-ca.pem"), ClientCert: filepath.Join(dir, "runtime-client.pem"),
		ClientKey: filepath.Join(dir, "runtime-client.key"),
	}
	write := func(path string, raw []byte) {
		t.Helper()
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal("write private fixture failed")
		}
	}
	if os.Getenv("GUARD_EXTERNAL_METRICS_EFFECT") == "1" {
		config.Metrics = provisionMetricsPermitFixture(t, admin, writerConfig, asDSN)
	}
	if bin := os.Getenv("GUARD_LITERAL_COMPOSED_BIN"); bin != "" {
		if !filepath.IsAbs(bin) || config.Metrics == nil || os.Getenv("GUARD_EXTERNAL_KNOWN_READ") != "1" {
			t.Fatal("literal Guard mode requires exact isolated known read fixture")
		}
		config.LiteralGuardBin = bin
		config.LiteralGuardFull = os.Getenv("GUARD_LITERAL_COMPOSED_FULL") == "1"
	}

	write(config.ClientCA, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Raw}))
	var chain []byte
	for _, der := range client.Certificate {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	write(config.ClientCert, chain)
	key, err := x509.MarshalPKCS8PrivateKey(client.PrivateKey)
	if err != nil {
		t.Fatal("marshal isolated Runtime test key failed")
	}
	write(config.ClientKey, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key}))
	path := filepath.Join(dir, "bound.json")
	raw, err := json.Marshal(config)
	if err != nil {
		t.Fatal("marshal fixture configuration failed")
	}
	write(path, raw)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", script, "golden-path")
	cmd.Dir = workdir
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "GUARD_PG_DSN=") && !strings.HasPrefix(entry, "ACP_GUARD_BOUND_CONFIG=") {
			cmd.Env = append(cmd.Env, entry)
		}
	}
	cmd.Env = append(cmd.Env, "ACP_GUARD_BOUND_CONFIG="+path)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("actual source-pinned orchestration failed: %v", err)
	}
	receipt, err := os.ReadFile(path + ".operation")
	if err != nil || !acceptedOperationID(string(receipt)) {
		t.Fatal("same-operation fixture receipt missing")
	}
	var ops, snapshots, identities, events, permits int
	var id, submissionKey string
	if err := admin.QueryRowContext(ctx, `SELECT operation_id::text,submission_key FROM guard_action_operations`).Scan(&id, &submissionKey); err != nil ||
		id != string(receipt) {
		t.Fatal("unexpected final operation selector")
	}
	if os.Getenv("ACP_GUARD_RUNTIME_SUBMISSION") == "1" {
		if !regexp.MustCompile(`^decision-step-[0-9a-f]{64}$`).MatchString(submissionKey) {
			t.Fatal("expected Runtime-owned decision-step key")
		}
	} else if submissionKey != "composed-original-key" {
		t.Fatal("unexpected legacy fixture key")
	}
	if err := admin.QueryRowContext(ctx, `SELECT
		(SELECT count(*) FROM guard_action_operations),
		(SELECT count(*) FROM guard_accepted_submission_snapshots),
		(SELECT count(*) FROM guard_original_runtime_identities),
		(SELECT count(*) FROM guard_outbox_events),
		(SELECT count(*) FROM guard_permits)`).Scan(&ops, &snapshots, &identities, &events, &permits); err != nil {
		t.Fatal(err)
	}
	wantPermits := 0
	if config.Metrics != nil {
		wantPermits = 1
		var approvals, risks, revokedRisks, claims, audits, unknowns, observations int
		if err := admin.QueryRowContext(ctx, `SELECT
			(SELECT count(*) FROM guard_approval_events),
			(SELECT count(*) FROM guard_metrics_risk.risk_decisions),
			(SELECT count(*) FROM guard_metrics_risk.risk_revocations),
			(SELECT count(*) FROM guard_operation_intents WHERE state='UNKNOWN'),
			(SELECT count(*) FROM guard_execution_audit),
			(SELECT count(*) FROM guard_operation_unknown_events WHERE reason='ACK_LOST'),
			(SELECT count(*) FROM guard_provider_observations WHERE outcome='FOUND')`).Scan(&approvals, &risks, &revokedRisks, &claims, &audits, &unknowns, &observations); err != nil {
			t.Fatal(err)
		}
		if config.Metrics.Result.Role != "" {
			var success, results int
			if err := admin.QueryRowContext(ctx, "SELECT (SELECT count(*) FROM guard_operation_intents WHERE state='SUCCEEDED'),(SELECT count(*) FROM guard_known_read_results)").Scan(&success, &results); err != nil || success != 1 || results != 1 || approvals != 2 || risks != 1 || revokedRisks != 1 || claims != 0 || audits != 1 || unknowns != 0 || observations != 0 {
				t.Fatalf("known read durable totals invalid success=%d results=%d: %v", success, results, err)
			}
			t.Log("GUARD_KNOWN_READ_DURABLE_COUNTS_PASS success=1 result=1 unknown=0")
		} else {
			if approvals != 2 || risks != 1 || revokedRisks != 1 || claims != 1 || audits != 1 || unknowns != 1 || observations != 1 {
				t.Fatalf("unexpected metrics journal totals %d/%d/%d/%d/%d/%d/%d", approvals, risks, revokedRisks, claims, audits, unknowns, observations)
			}
			t.Log("GUARD_METRICS_DURABLE_COUNTS_PASS approval_events=2 risk=1 risk_revocation=1 claim=1 audit=1 unknown=1 observed=1")
		}
	}
	if ops != 1 || snapshots != 1 || identities != 1 || events != 1 || permits != wantPermits {
		t.Fatalf("final durable ledger counts: %d %d %d %d %d", ops, snapshots, identities, events, permits)
	}
	t.Logf("GUARD_LIVE_BOUND_AUTHORITY_CONTROLLER_PASS operation=%s operations=1 snapshots=1 identities=1 outbox=1 permits=%d production=false", id, permits)
}
