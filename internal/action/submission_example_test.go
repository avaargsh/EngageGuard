package action_test

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/avaargsh/EngageGuard/internal/action"
)

// usageSubmission is the exact caller body these examples parse and digest.
// SubmissionDigest hashes these bytes, so the text must stay unchanged.
func usageSubmission() []byte {
	return []byte(`{"schema_version":"action-submission.v1","run_id":"run-1","decision_id":"dec-1","plan_id":"plan-1","plan_hash":"` + strings.Repeat("a", 64) + `","step_id":"step-1","capability":{"id":"workspace.write","version":"1.0.0"},"resource_ref":"workspace-1","arguments":{"path":"docs/a.txt","content":"hi","metadata":{"revision":2}}}`)
}

// ParseActionSubmission reads caller-only JSON. The result is untrusted intent.
func ExampleParseActionSubmission() {
	submission, err := action.ParseActionSubmission(usageSubmission())
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(submission.SchemaVersion)
	fmt.Println(submission.RunID)
	fmt.Println(submission.Capability.ID)
	fmt.Println(submission.Capability.Version)
	fmt.Println(submission.ResourceRef)
	// Output:
	// action-submission.v1
	// run-1
	// workspace.write
	// 1.0.0
	// workspace-1
}

// ValidateSubmissionKey checks the Idempotency-Key syntax. It does not assign an operation id.
func ExampleValidateSubmissionKey() {
	key := "run-1:step.2"
	if err := action.ValidateSubmissionKey(key); err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(key)
	fmt.Println("valid")
	// Output:
	// run-1:step.2
	// valid
}

// SubmissionDigest is the exact-byte replay fingerprint of the accepted caller body.
func ExampleSubmissionDigest() {
	digest, err := action.SubmissionDigest(usageSubmission())
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(digest)
	// Output:
	// 257f3c8c6928b172e506a186257c9690ac45d1c1408be0caee2daf649e73f269
}

// ParseActionSubmission rejects a caller-supplied capability contract digest.
func ExampleParseActionSubmission_rejectsContractSHA256() {
	forged := bytes.Replace(usageSubmission(), []byte(`"version":"1.0.0"`), []byte(`"version":"1.0.0","contract_sha256":"`+strings.Repeat("b", 64)+`"`), 1)
	_, err := action.ParseActionSubmission(forged)
	if err == nil {
		fmt.Println("accepted")
		return
	}
	fmt.Println(err)
	// Output:
	// unknown or noncanonical capability field "contract_sha256"
}
