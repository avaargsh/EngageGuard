package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestResolvedPreEffectLedgerExactClaimAndRevocation(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	service, _, resolved := acceptedPermitIssuer(t, store)
	permit, err := service.Issue(ctx, resolved)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.InspectResolvedPreEffectLedger(ctx, permit.PermitID, "00000000-0000-4000-8000-000000000001", resolved); !errors.Is(err, ErrPreEffectBlocked) {
		t.Fatalf("unclaimed Permit accepted: %v", err)
	}
	intent, err := store.ClaimResolvedActionIntent(ctx, permit.PermitID, resolved)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.InspectResolvedPreEffectLedger(ctx, permit.PermitID, intent.AttemptID, resolved); err != nil {
		t.Fatalf("exact resolved claim rejected: %v", err)
	}

	changed := resolved
	changed.Arguments = []byte(`{"path":"docs/other.md","content_sha256":"` + strings.Repeat("c", 64) + `"}`)
	if err := store.InspectResolvedPreEffectLedger(ctx, permit.PermitID, intent.AttemptID, changed); !errors.Is(err, ErrPreEffectBlocked) {
		t.Fatalf("changed arguments accepted: %v", err)
	}
	changed = resolved
	changed.Capability.ContractSHA256 = strings.Repeat("d", 64)
	if err := store.InspectResolvedPreEffectLedger(ctx, permit.PermitID, intent.AttemptID, changed); !errors.Is(err, ErrPreEffectBlocked) {
		t.Fatalf("changed capability contract accepted: %v", err)
	}
	changed = resolved
	changed.TenantID = "tenant-b"
	if err := store.InspectResolvedPreEffectLedger(ctx, permit.PermitID, intent.AttemptID, changed); !errors.Is(err, ErrPreEffectBlocked) {
		t.Fatalf("different tenant accepted: %v", err)
	}
	changed = resolved
	changed.Audience = "other-executor"
	if err := store.InspectResolvedPreEffectLedger(ctx, permit.PermitID, intent.AttemptID, changed); !errors.Is(err, ErrPreEffectBlocked) {
		t.Fatalf("different audience accepted: %v", err)
	}
	if err := store.InspectResolvedPreEffectLedger(ctx, permit.PermitID, "00000000-0000-4000-8000-000000000001", resolved); !errors.Is(err, ErrPreEffectBlocked) {
		t.Fatalf("wrong attempt accepted: %v", err)
	}
	revoked, err := store.RevokeScopedPermit(ctx, resolved.TenantID, permit.PermitID, "resolved-pre-effect", "SECURITY_RESPONSE")
	if err != nil || !revoked {
		t.Fatalf("revoke: %t %v", revoked, err)
	}
	if err := store.InspectResolvedPreEffectLedger(ctx, permit.PermitID, intent.AttemptID, resolved); !errors.Is(err, ErrPreEffectBlocked) {
		t.Fatalf("revoked claim accepted: %v", err)
	}
}

func TestResolvedPreEffectLedgerRejectsUnknown(t *testing.T) {
	store, _ := integrationStore(t)
	ctx := context.Background()
	service, _, resolved := acceptedPermitIssuer(t, store)
	permit, err := service.Issue(ctx, resolved)
	if err != nil {
		t.Fatal(err)
	}
	intent, err := store.ClaimResolvedActionIntent(ctx, permit.PermitID, resolved)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.MarkDispatchUnknown(ctx, resolved.TenantID, resolved.OperationID, intent.AttemptID, "ACK_LOST"); err != nil {
		t.Fatal(err)
	}
	if err := store.InspectResolvedPreEffectLedger(ctx, permit.PermitID, intent.AttemptID, resolved); !errors.Is(err, ErrPreEffectBlocked) {
		t.Fatalf("UNKNOWN attempt accepted: %v", err)
	}
}
