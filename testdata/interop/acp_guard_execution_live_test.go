package runtimeinspect

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/pem"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// Copied only into the ephemeral source-pinned ACP test checkout. Start the
// separately compiled Runtime guard-authority-api, never a replacement
// HTTP server or a Decision-derived Attempt/Turn observation.
func startGuardExecutionAuthorityCandidate(t *testing.T, ctx context.Context, dsn, dir, tenant string) ([]string, string) {
	t.Helper()
	binary := os.Getenv("ACP_RUNTIME_GUARD_AUTHORITY_BIN")
	u, err := url.Parse(dsn)
	if binary == "" || err != nil || u.Hostname() != "127.0.0.1" || u.Path != "/runtime_golden" {
		t.Fatal("dedicated Runtime Golden Path authority fixture required")
	}
	admin, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal("Runtime isolated authority provisioning failed")
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
	var actual string
	if err := admin.QueryRow(ctx, "SELECT current_database()").Scan(&actual); err != nil || actual != "runtime_golden" {
		t.Fatal("unexpected Runtime fixture database")
	}
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal(err)
	}
	password := hex.EncodeToString(random[:])
	role := "guard_exec_read_" + password[:16]
	quoted := pgx.Identifier{role}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE ROLE "+quoted+" LOGIN PASSWORD '"+password+"'"); err != nil {
		t.Fatal("Runtime Guard reader LOGIN provisioning failed")
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if _, err := admin.Exec(cleanup, "DROP OWNED BY "+quoted); err != nil {
			t.Error("Runtime Guard reader grant cleanup failed")
		}
		if _, err := admin.Exec(cleanup, "DROP ROLE "+quoted); err != nil {
			t.Error("Runtime Guard reader LOGIN cleanup failed")
		}
	})
	for _, statement := range []string{
		"GRANT USAGE ON SCHEMA public TO " + quoted,
		"GRANT SELECT ON runs,runtime_run_principal_snapshots,runtime_run_attempts,runtime_current_attempts,runtime_decision_turns,runtime_circuit_breakers TO " + quoted,
	} {
		if _, err := admin.Exec(ctx, statement); err != nil {
			t.Fatal("Runtime Guard reader grant failed")
		}
	}
	u.User = url.UserPassword(role, password)
	readConn, err := pgx.Connect(ctx, u.String())
	if err != nil {
		t.Fatal("Runtime Guard independent reader unavailable")
	}
	var session, current string
	var allowed bool
	err = readConn.QueryRow(ctx, "SELECT session_user,current_user,has_table_privilege(current_user,'public.runtime_current_attempts','SELECT')").Scan(&session, &current, &allowed)
	if err != nil || session != role || current != role || !allowed {
		_ = readConn.Close(ctx)
		t.Fatal("Runtime Guard independent LOGIN or current Attempt grant missing")
	}
	if _, err := readConn.Exec(ctx, "UPDATE public.runtime_current_attempts SET generation=generation WHERE false"); err == nil {
		_ = readConn.Close(ctx)
		t.Fatal("Runtime Guard reader acquired write permission")
	}
	_ = readConn.Close(ctx)
	const peer = "spiffe://example.org/ns/guard/sa/engageguard"
	const serverID = "spiffe://example.org/ns/runtime/sa/guard-authority"
	_, server, client := testSPIFFECertificatesFor(t, serverID, peer)
	serverCert, serverKey := filepath.Join(dir, "guard-execution-server.pem"), filepath.Join(dir, "guard-execution-server.key")
	clientCert, clientKey := filepath.Join(dir, "guard-execution-client.pem"), filepath.Join(dir, "guard-execution-client.key")
	roots := filepath.Join(dir, "guard-execution-ca.pem")
	writeProcessCertificate(t, serverCert, serverKey, server)
	writeProcessCertificate(t, clientCert, clientKey, client)
	if err := os.WriteFile(roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate[1]}), 0600); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	_ = listener.Close()
	proc := exec.Command(binary)
	proc.Env = append(goldenPathChildEnvironment(),
		"RUNTIME_GUARD_AUTHORITY_DATABASE_URL="+u.String(),
		"RUNTIME_GUARD_AUTHORITY_TLS_CERT="+serverCert,
		"RUNTIME_GUARD_AUTHORITY_TLS_KEY="+serverKey,
		"RUNTIME_GUARD_AUTHORITY_CLIENT_CA="+roots,
		"RUNTIME_GUARD_AUTHORITY_PEER_SPIFFE_ID="+peer,
		"RUNTIME_GUARD_AUTHORITY_TENANT="+tenant,
		"RUNTIME_GUARD_AUTHORITY_LISTEN_ADDR="+addr)
	logFile, err := os.OpenFile(filepath.Join(dir, "guard-execution-authority.log"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		t.Fatal(err)
	}
	proc.Stdout, proc.Stderr = logFile, logFile
	if err := proc.Start(); err != nil {
		_ = logFile.Close()
		t.Fatal(err)
	}
	_ = logFile.Close()
	t.Cleanup(func() { _ = proc.Process.Kill(); _ = proc.Wait() })
	ready, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	for {
		conn, err := (&net.Dialer{Timeout: time.Second}).DialContext(ready, "tcp", addr)
		if err == nil {
			_ = conn.Close()
			break
		}
		select {
		case <-ready.Done():
			t.Fatal("actual Runtime Guard execution authority did not listen")
		case <-time.After(50 * time.Millisecond):
		}
	}
	t.Log("ACP_RUNTIME_GUARD_EXECUTION_FIXTURE_READY independent_login=true current_attempt_select=true write_denied=true listener=real production=false")
	return []string{
		"DECISION_LIVE_GUARD_COMPOSED_EXECUTION_ORIGIN=https://" + addr,
		"DECISION_LIVE_GUARD_COMPOSED_EXECUTION_PEER=" + serverID,
		"DECISION_LIVE_GUARD_COMPOSED_EXECUTION_ROOTS=" + roots,
		"DECISION_LIVE_GUARD_COMPOSED_EXECUTION_CERT=" + clientCert,
		"DECISION_LIVE_GUARD_COMPOSED_EXECUTION_KEY=" + clientKey,
	}, role
}
