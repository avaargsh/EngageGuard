package main

import (
	"context"
	"encoding/json"
	"net/url"
	"os"
	"strings"

	"github.com/avaargsh/EngageGuard/internal/acceptance/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// Initialize a fresh isolated owner database only. The owner credential is
// never loaded by serve, claim, or prepare-review.
func initialize(ctx context.Context, path string) error {
	if os.Geteuid() == 0 {
		return errConfig
	}
	raw, err := privateBytes(path, 8192)
	if err != nil {
		return err
	}
	defer clear(raw)
	dsn := strings.TrimSuffix(string(raw), "\n")
	u, err := url.Parse(dsn)
	if err != nil || u.Scheme != "postgres" || !numericLoopback(u.Host) || u.User == nil ||
		!restrictedRole.MatchString(u.User.Username()) || !strings.HasPrefix(u.User.Username(), "guard_local_owner_") ||
		u.RawQuery != "sslmode=disable" || u.RawPath != "" || u.Fragment != "" || u.ForceQuery || u.Opaque != "" ||
		!localDatabase.MatchString(strings.TrimPrefix(u.Path, "/")) {
		return errConfig
	}
	password, ok := u.User.Password()
	if !ok || password == "" {
		return errConfig
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.Host != "127.0.0.1" || cfg.TLSConfig != nil || len(cfg.Fallbacks) != 0 || cfg.User != u.User.Username() || cfg.Database != strings.TrimPrefix(u.Path, "/") || cfg.Password != password {
		return errConfig
	}
	cfg.RuntimeParams = map[string]string{"search_path": "guard_bound"}
	db := stdlib.OpenDB(*cfg)
	defer db.Close()
	db.SetMaxOpenConns(1)
	pin, err := postgres.InstallFreshLocalKnownReadProfile(ctx, db)
	if err != nil {
		return errConfig
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]string{"profile": "guard-bound-known-read-v21", "catalog_pin": pin, "production": "false"})
}
