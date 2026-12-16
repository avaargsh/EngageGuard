package action

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// Both the untrusted ingress and the Guard-resolved hash boundary must
// enforce the same existing v1 capability-version schema constraint.
func TestCapabilityVersionV1SchemaAndActionBoundaries(t *testing.T) {
	for _, path := range []string{
		"../../docs/contracts/action-submission.v1.schema.json",
		"../../docs/contracts/action-request.v1.schema.json",
	} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		var schema struct {
			Defs struct {
				Capability struct {
					Properties struct {
						Version struct {
							MaxLength int    `json:"maxLength"`
							Pattern   string `json:"pattern"`
						} `json:"version"`
					} `json:"properties"`
				} `json:"capability"`
			} `json:"$defs"`
		}
		if err := json.Unmarshal(raw, &schema); err != nil {
			t.Fatal(err)
		}
		v := schema.Defs.Capability.Properties.Version
		if v.MaxLength != maxCapabilityVersionBytes || v.Pattern != "^[!-~]{1,128}$" {
			t.Fatalf("%s: unexpected version contract %+v", path, v)
		}
	}
	for _, n := range []int{128, 129, 512} {
		version := strings.Repeat("v", n)
		want := n == 128
		raw := bytes.Replace(exampleSubmission(), []byte(`"version":"1.0.0"`), []byte(`"version":"`+version+`"`), 1)
		if bytes.Equal(raw, exampleSubmission()) {
			t.Fatal("submission fixture did not change")
		}
		_, parseErr := ParseActionSubmission(raw)
		if (parseErr == nil) != want {
			t.Fatalf("submission version length %d: %v", n, parseErr)
		}
		_, digestErr := SubmissionDigest(raw)
		if (digestErr == nil) != want {
			t.Fatalf("submission digest version length %d: %v", n, digestErr)
		}
		resolved := validActionRequest()
		resolved.Capability.Version = version
		_, hashErr := ActionHash(resolved)
		if (hashErr == nil) != want {
			t.Fatalf("resolved ActionHash version length %d: %v", n, hashErr)
		}
	}
}
