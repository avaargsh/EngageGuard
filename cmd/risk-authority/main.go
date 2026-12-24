package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/avaargsh/EngageGuard/internal/riskauthority"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func main() {
	if err := run(); err != nil {
		log.Printf("risk-authority: %v", err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) != 2 || (os.Args[1] != "migrate" && os.Args[1] != "serve") {
		return errors.New("usage: risk-authority migrate|serve")
	}
	dsn, schema := os.Getenv("RISK_AUTHORITY_DSN"), os.Getenv("RISK_AUTHORITY_SCHEMA")
	if dsn == "" || schema == "" {
		return errors.New("RISK_AUTHORITY_DSN and RISK_AUTHORITY_SCHEMA are required")
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return err
	}
	defer db.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	store, err := riskauthority.NewPostgres(db, schema)
	if err != nil {
		return err
	}
	if os.Args[1] == "migrate" {
		if err := store.Migrate(ctx); err != nil {
			return err
		}
		return store.VerifySchema(ctx)
	}
	if err := store.VerifySchema(ctx); err != nil {
		return err
	}
	trustDomain := os.Getenv("RISK_AUTHORITY_TRUST_DOMAIN")
	root, err := base64.StdEncoding.DecodeString(os.Getenv("RISK_AUTHORITY_POLICY_ROOT_PUBLIC_KEY"))
	if err != nil || len(root) != ed25519.PublicKeySize {
		return errors.New("RISK_AUTHORITY_POLICY_ROOT_PUBLIC_KEY must be a base64 Ed25519 public key")
	}
	service, err := riskauthority.NewService(riskauthority.Config{
		TrustDomain: trustDomain, PolicyRootPublicKey: ed25519.PublicKey(root),
		MaxDecisionTTL: 15 * time.Minute, Now: time.Now,
	}, store)
	if err != nil {
		return err
	}
	certificate, err := tls.LoadX509KeyPair(os.Getenv("RISK_AUTHORITY_SERVER_CERT_FILE"), os.Getenv("RISK_AUTHORITY_SERVER_KEY_FILE"))
	if err != nil {
		return fmt.Errorf("load server certificate: %w", err)
	}
	caPEM, err := os.ReadFile(os.Getenv("RISK_AUTHORITY_CLIENT_CA_FILE"))
	if err != nil {
		return fmt.Errorf("read client CA: %w", err)
	}
	clientRoots := x509.NewCertPool()
	if !clientRoots.AppendCertsFromPEM(caPEM) {
		return errors.New("RISK_AUTHORITY_CLIENT_CA_FILE contains no valid certificates")
	}
	address := os.Getenv("RISK_AUTHORITY_LISTEN_ADDR")
	if address == "" {
		address = "127.0.0.1:9443"
	}
	serverSPIFFE := os.Getenv("RISK_AUTHORITY_SERVER_SPIFFE")
	if serverSPIFFE == "" {
		serverSPIFFE = "spiffe://" + trustDomain + "/ns/risk-authority/sa/api"
	}
	server, err := riskauthority.NewMTLSHTTPServer(address, riskauthority.NewHandler(service), certificate, clientRoots, serverSPIFFE)
	if err != nil {
		return err
	}
	stop, stopCancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopCancel()
	errCh := make(chan error, 1)
	go func() { errCh <- server.ListenAndServeTLS("", "") }()
	select {
	case <-stop.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			return err
		}
		err := <-errCh
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}
