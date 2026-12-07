package admission

import (
	"context"
	"encoding/hex"
	"net/http"
	"regexp"

	"github.com/avaargsh/EngageGuard/internal/acceptance/postgres"
	"github.com/avaargsh/EngageGuard/internal/action"
)

// Internal candidate only. The bound mode has no legacy store, so an
// unavailable bound writer cannot downgrade to tenant-only acceptance.
// Existing production listener construction intentionally rejects it.
type boundAdmissionStore interface {
	AcceptOriginalIdentity(context.Context, postgres.OriginalRuntimeIdentity, string, []byte) (postgres.Operation, bool, error)
}

func newBoundAdmissionCandidateHandler(resolver *SPIFFEMTLSResolver, verifier RunVerifier, store boundAdmissionStore) http.Handler {
	return &handler{resolver: resolver, verifier: verifier, bound: store, strict: true}
}

func resolveBoundAdmissionIdentity(ctx context.Context, resolver PrincipalResolver, request *http.Request) (Principal, postgres.OriginalRuntimeIdentity, error) {
	pinned, ok := resolver.(*SPIFFEMTLSResolver)
	if !ok || pinned == nil {
		return Principal{}, postgres.OriginalRuntimeIdentity{}, ErrUnauthenticated
	}
	observed, err := pinned.resolveOriginalRuntimeIdentity(ctx, request)
	if err != nil {
		return Principal{}, postgres.OriginalRuntimeIdentity{}, err
	}
	p := observed.Principal
	return p, postgres.OriginalRuntimeIdentity{
		SchemaVersion: observed.SchemaVersion, TenantID: p.TenantID, SubjectID: p.SubjectID,
		ActorID: p.ActorID, WorkloadID: p.WorkloadID, ServiceID: p.ServiceID,
		SPIFFEID: observed.SPIFFEID, TrustRootSHA256: hex.EncodeToString(observed.TrustRootSHA256[:]),
	}, nil
}

var boundReceiptOperationPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func validBoundAdmissionReceipt(op postgres.Operation, key string, raw []byte) bool {
	digest, err := action.SubmissionDigest(raw)
	return err == nil && boundReceiptOperationPattern.MatchString(op.OperationID) &&
		op.SubmissionKey == key && op.SubmissionDigest == digest
}
