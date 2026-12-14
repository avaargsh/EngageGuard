package action_test

import (
	"fmt"
	"strings"

	"github.com/avaargsh/EngageGuard/internal/action"
)

// usageResolvedAction is a value this example builds for ActionHash.
// Guard must resolve these fields from trusted state. They are not caller JSON.
func usageResolvedAction() action.ActionRequest {
	return action.ActionRequest{
		SchemaVersion: "action-request.v1",
		TenantID:      "tenant-1",
		SubjectID:     "user-1",
		ActorID:       "actor-1",
		WorkloadID:    "runtime-1",
		AgentID:       "agent-1",
		RunID:         "run-1",
		DecisionID:    "decision-1",
		PlanID:        "plan-1",
		PlanHash:      strings.Repeat("f", 64),
		StepID:        "step-1",
		OperationID:   "operation-server-1",
		Capability: action.ActionCapabilityRef{
			ID:             "workspace.write",
			Version:        "1.0.0",
			ContractSHA256: strings.Repeat("a", 64),
		},
		ResourceRef:       "workspace-1",
		Arguments:         []byte(`{"path":"reports/out.txt","content_sha256":"` + strings.Repeat("b", 64) + `"}`),
		ToolBindingDigest: strings.Repeat("c", 64),
		PolicyVersion:     "policy-v1",
		Audience:          "workspace-executor",
	}
}

// ActionHash canonicalizes a resolved ActionRequest and returns the action digest.
// Reordered argument keys hash the same. The function does not return canonical bytes.
func ExampleActionHash() {
	resolved := usageResolvedAction()
	hash, err := action.ActionHash(resolved)
	if err != nil {
		fmt.Println(err)
		return
	}
	resolved.Arguments = []byte(`{"content_sha256":"` + strings.Repeat("b", 64) + `","path":"reports/out.txt"}`)
	reordered, err := action.ActionHash(resolved)
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(hash)
	fmt.Println(reordered)
	fmt.Println(action.ApprovalMatchesActionHash(hash, resolved))
	// Output:
	// 28945383c733a9e23d0009f60a59a519fcd090e07ddaa1e95273d94107ad65e1
	// 28945383c733a9e23d0009f60a59a519fcd090e07ddaa1e95273d94107ad65e1
	// true
}
