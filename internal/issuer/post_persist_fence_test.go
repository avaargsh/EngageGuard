package issuer

import (
	"context"
	"errors"
	"testing"
	"time"
)

type postPersistFenceLedger struct {
	afterPersist func()
	calls        int
}

func (l *postPersistFenceLedger) PersistIssuedPermit(_ context.Context, draft PermitDraft, _ time.Duration) (PersistedPermit, error) {
	l.calls++
	l.afterPersist()
	return PersistedPermit{PermitID: "10000000-0000-4000-8000-000000000010", Values: draft.Values()}, nil
}

func TestIssuerPostPersistFence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		cancel bool
		delay  time.Duration
	}{
		{name: "canceled after durable write", cancel: true},
		{name: "expires during durable write", delay: 2 * time.Minute},
		{name: "expires before durable write returns", delay: 2*time.Minute + time.Microsecond},
		{name: "issuer clock regresses", delay: -time.Second},
		{name: "still valid after durable write", delay: time.Second},
		{name: "valid one microsecond before expiry", delay: 2*time.Minute - time.Microsecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Date(2026, 11, 24, 7, 0, 0, 0, time.UTC)
			resolved := resolvedActionRequest()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			authority := &actionRequestAuthority{result: authorizationForAction(t, resolved, now)}
			ledger := &postPersistFenceLedger{afterPersist: func() {
				now = now.Add(tc.delay)
				if tc.cancel {
					cancel()
				}
			}}
			service, err := New(Config{
				IssuerIdentity: "spiffe://platform.example/ns/guard/sa/issuer",
				MaxTTL:         5 * time.Minute,
				Now:            func() time.Time { return now },
			}, authority, ledger)
			if err != nil {
				t.Fatal(err)
			}
			permit, err := service.Issue(ctx, resolved)
			if ledger.calls != 1 {
				t.Fatalf("ledger calls=%d, want 1", ledger.calls)
			}
			switch {
			case tc.cancel:
				if !errors.Is(err, ErrUnavailable) || !errors.Is(err, context.Canceled) || permit != (ScopedPermit{}) {
					t.Fatalf("canceled post-persist result: permit=%+v err=%v", permit, err)
				}
			case tc.delay >= 2*time.Minute || tc.delay < 0:
				if !errors.Is(err, ErrUnavailable) || permit != (ScopedPermit{}) {
					t.Fatalf("invalid post-persist result: permit=%+v err=%v", permit, err)
				}
			default:
				if err != nil || permit.PermitID == "" {
					t.Fatalf("valid post-persist result: permit=%+v err=%v", permit, err)
				}
			}
		})
	}
}

func TestIssuerPostPersistAuthorityFence(t *testing.T) {
	for _, phase := range []string{"unchanged", "denied", "unavailable", "risk_drift", "attempt_drift", "shortened_deadline"} {
		t.Run(phase, func(t *testing.T) {
			now := time.Date(2026, 12, 4, 3, 0, 0, 0, time.UTC)
			resolved := resolvedActionRequest()
			auth := &fakeAuthority{result: authorizationForAction(t, resolved, now)}
			ledger := &postPersistFenceLedger{afterPersist: func() {
				switch phase {
				case "denied":
					auth.err = ErrDenied
				case "unavailable":
					auth.err = ErrUnavailable
				case "risk_drift":
					auth.result.RiskRevision = "different-risk"
				case "attempt_drift":
					auth.result.RuntimeAttemptID = "different-attempt"
				case "shortened_deadline":
					auth.result.ValidUntil = now.Add(time.Minute)
				}
			}}
			service, err := New(Config{
				IssuerIdentity: "spiffe://platform.example/ns/guard/sa/issuer",
				MaxTTL:         5 * time.Minute,
				Now:            func() time.Time { return now },
			}, auth, ledger)
			if err != nil {
				t.Fatal(err)
			}
			permit, err := service.Issue(context.Background(), resolved)
			if ledger.calls != 1 || auth.calls != 2 {
				t.Fatalf("expected one durable write and two authority observations: %d/%d", ledger.calls, auth.calls)
			}
			if phase == "unchanged" {
				if err != nil || permit.PermitID == "" {
					t.Fatalf("unchanged authority denied: %v", err)
				}
				return
			}
			want := ErrDenied
			if phase == "unavailable" {
				want = ErrUnavailable
			}
			if !errors.Is(err, want) || permit != (ScopedPermit{}) {
				t.Fatalf("stale authority returned Permit: %+v %v", permit, err)
			}
		})
	}
}
