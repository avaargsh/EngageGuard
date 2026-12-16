package postgres

import (
	"context"
	"errors"
	"testing"

	"github.com/avaargsh/EngageGuard/internal/action"
)

func TestResolvedClaimResponseLossReadOnlyRecovery(t *testing.T) {
	store, db := integrationStore(t)
	ctx := context.Background()
	service, _, resolved := acceptedPermitIssuer(t, store)
	permit, err := service.Issue(ctx, resolved)
	if err != nil {
		t.Fatal(err)
	}
	if state, err := store.GetResolvedDispatchStateByPermit(ctx, permit.PermitID, resolved); !errors.Is(err, ErrDispatchNotFound) || state != (DispatchState{}) {
		t.Fatalf("unclaimed Permit produced dispatch observation: %+v %v", state, err)
	}

	// Discard the claim response from the recovery path. The new store
	// knows only the original trusted action and Permit, not the Attempt ID.
	claimed, err := store.ClaimResolvedActionIntent(ctx, permit.PermitID, resolved)
	if err != nil {
		t.Fatal(err)
	}
	recovered := newPinnedStoreCopy(t, store)
	observed, err := recovered.GetResolvedDispatchStateByPermit(ctx, permit.PermitID, resolved)
	if err != nil || observed.TenantID != claimed.TenantID || observed.OperationID != claimed.OperationID ||
		observed.PermitID != claimed.PermitID || observed.AttemptID != claimed.AttemptID ||
		observed.ActionHash != claimed.ActionHash || observed.State != "DISPATCHING" {
		t.Fatalf("lost claim response: observed=%+v claimed=%+v err=%v", observed, claimed, err)
	}
	if _, err := recovered.ClaimResolvedActionIntent(ctx, permit.PermitID, resolved); !errors.Is(err, ErrPermitAlreadyClaimed) {
		t.Fatalf("recovery reopened claim: %v", err)
	}

	for _, tc := range []struct {
		name string
		edit func(*action.ActionRequest)
	}{
		{"tenant", func(a *action.ActionRequest) { a.TenantID = "tenant-other" }},
		{"operation", func(a *action.ActionRequest) { a.OperationID = "11111111-1111-4111-8111-111111111111" }},
		{"action hash", func(a *action.ActionRequest) { a.PolicyVersion = "policy-other" }},
		{"audience", func(a *action.ActionRequest) { a.Audience = "other-executor" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := resolved
			tc.edit(&changed)
			got, err := recovered.GetResolvedDispatchStateByPermit(ctx, permit.PermitID, changed)
			if !errors.Is(err, ErrDispatchNotFound) || got != (DispatchState{}) {
				t.Fatalf("drift leaked observation: %+v %v", got, err)
			}
		})
	}
	if got, err := recovered.GetResolvedDispatchStateByPermit(ctx, "11111111-1111-4111-8111-111111111111", resolved); !errors.Is(err, ErrDispatchNotFound) || got != (DispatchState{}) {
		t.Fatalf("foreign Permit leaked observation: %+v %v", got, err)
	}

	if _, err := recovered.MarkDispatchUnknown(ctx, resolved.TenantID, resolved.OperationID, observed.AttemptID, "ACK_LOST"); err != nil {
		t.Fatal(err)
	}
	if revoked, err := recovered.RevokeScopedPermit(ctx, resolved.TenantID, permit.PermitID, "claim-recovery-incident", "SECURITY_RESPONSE"); err != nil || !revoked {
		t.Fatalf("revoke: %t %v", revoked, err)
	}
	observed, err = recovered.GetResolvedDispatchStateByPermit(ctx, permit.PermitID, resolved)
	if err != nil || observed.AttemptID != claimed.AttemptID || observed.State != "UNKNOWN" || observed.Reason != "ACK_LOST" {
		t.Fatalf("historical UNKNOWN lost after revoke: %+v %v", observed, err)
	}
	if err := recovered.InspectResolvedPreEffectLedger(ctx, permit.PermitID, observed.AttemptID, resolved); !errors.Is(err, ErrPreEffectBlocked) {
		t.Fatalf("historical observation allowed effect: %v", err)
	}
	var permits, intents, audits, unknown int
	if err := db.QueryRowContext(ctx, `
		SELECT (SELECT count(*) FROM guard_permits),
		       (SELECT count(*) FROM guard_operation_intents),
		       (SELECT count(*) FROM guard_execution_audit WHERE event_type='guard.operation.dispatching.v1'),
		       (SELECT count(*) FROM guard_operation_unknown_events)
	`).Scan(&permits, &intents, &audits, &unknown); err != nil || permits != 1 || intents != 1 || audits != 1 || unknown != 1 {
		t.Fatalf("duplicate or missing rows: %d/%d/%d/%d %v", permits, intents, audits, unknown, err)
	}
}
