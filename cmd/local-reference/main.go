// local-reference is an explicitly isolated development-only Guard frontend.
// It does not enable a default deployment or general dispatch.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/avaargsh/EngageGuard/internal/admission"
)

func main() {
	if err := run(); err != nil {
		// All errors are fixed categories; do not echo configuration or DSNs.
		fmt.Fprintln(os.Stderr, "Guard local-reference:", err)
		os.Exit(1)
	}
}
func run() error {
	if len(os.Args) == 3 && os.Args[1] == "init" {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		return initialize(ctx, os.Args[2])
	}
	if len(os.Args) < 3 || (os.Args[1] != "serve" && os.Args[1] != "prepare-review" && os.Args[1] != "claim") ||
		((os.Args[1] == "serve" || os.Args[1] == "claim") && len(os.Args) != 3) || (os.Args[1] == "prepare-review" && len(os.Args) != 7) {
		return errors.New("usage: local-reference init OWNER_DSN_FILE | local-reference serve CONFIG | local-reference prepare-review CONFIG OPERATION ACTION_HASH APPROVAL_ID UTC_EXPIRY | local-reference claim CONFIG")
	}
	cfg, err := readConfig(os.Args[2])
	if err != nil {
		return errConfig
	}
	budget := 30 * time.Second
	if os.Args[1] != "serve" {
		budget = 60 * time.Second
	}
	startup, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	session, closeAll, err := cfg.frontend(startup)
	if err != nil {
		return errConfig
	}
	defer closeAll()
	front := session.front
	if os.Args[1] == "prepare-review" {
		expiry, err := time.Parse(time.RFC3339Nano, os.Args[6])
		if err != nil {
			return errConfig
		}
		_, offset := expiry.Zone()
		if offset != 0 {
			return errConfig
		}
		record, err := front.PrepareMetricsReview(startup, os.Args[3], os.Args[4], os.Args[5], expiry.UTC())
		if err != nil {
			return errors.New("pending review not created")
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"operation_id": record.Binding.OperationID, "action_hash": record.Binding.ActionHash, "approval_id": record.ID, "status": record.Status, "revision": record.Revision})
	}
	var execution *admission.LocalKnownReadExecution
	if cfg.Metrics != nil {
		operator, stopOperator, err := session.operator(startup, cfg.Metrics)
		if err != nil {
			return errConfig
		}
		defer stopOperator()
		if os.Args[1] == "claim" {
			if cfg.Metrics.PermitID != "" || cfg.Metrics.AttemptID != "" {
				return errors.New("claim requires unclaimed exact operator configuration")
			}
			a, err := operator.Claim(startup)
			if err != nil {
				return errors.New("claim denied or uncertain; do not retry dispatch")
			}
			return json.NewEncoder(os.Stdout).Encode(map[string]string{"operation_id": a.OperationID, "permit_id": a.PermitID, "attempt_id": a.AttemptID, "action_hash": a.ActionHash})
		}
		var stopExecutor func()
		execution, stopExecutor, err = session.executor(startup, cfg.Metrics, operator)
		if err != nil {
			return errConfig
		}
		defer stopExecutor()
	} else if os.Args[1] == "claim" {
		return errConfig
	}
	cancel()
	return serve(front, execution)
}
func serve(front *admission.LocalReferenceFrontend, execution *admission.LocalKnownReadExecution) error {
	servers := []*http.Server{front.Admission, front.ReviewEvidence, front.Approval}
	if execution != nil {
		servers = append(servers, execution.Server)
	}
	listeners := make([]net.Listener, 0, len(servers))
	for _, s := range servers {
		ln, err := net.Listen("tcp", s.Addr)
		if err != nil {
			for _, l := range listeners {
				_ = l.Close()
			}
			return errors.New("local listener bind failed")
		}
		listeners = append(listeners, ln)
	}
	defer func() {
		for _, l := range listeners {
			_ = l.Close()
		}
	}()
	stop, release := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer release()
	errs := make(chan error, len(servers))
	for i, s := range servers {
		go func(s *http.Server, l net.Listener) { errs <- s.ServeTLS(l, "", "") }(s, listeners[i])
	}
	fmt.Printf("GUARD_LOCAL_REFERENCE_READY admission=true reviewer_evidence=true approval=true execute=%t result=%t production=false\n", execution != nil, execution != nil)
	failed := false
	select {
	case <-stop.Done():
	case err := <-errs:
		failed = !errors.Is(err, http.ErrServerClosed)
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, s := range servers {
		if err := s.Shutdown(shutdown); err != nil {
			_ = s.Close()
			failed = true
		}
	}
	if failed {
		return errors.New("local listener exited or shutdown failed")
	}
	return nil
}
