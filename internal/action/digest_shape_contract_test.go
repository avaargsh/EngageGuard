package action

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// A JSON Schema dollar anchor may match before a final LF in some validators.
// Explicit length bounds keep both wire and resolved digest schemas aligned
// with the existing Go validator without introducing another hash format.
func TestSHA256V1SchemaAndActionBoundaries(t *testing.T) {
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
				Digest struct {
					MinLength int    `json:"minLength"`
					MaxLength int    `json:"maxLength"`
					Pattern   string `json:"pattern"`
				} `json:"sha256"`
			} `json:"$defs"`
		}
		if err := json.Unmarshal(raw, &schema); err != nil {
			t.Fatal(err)
		}
		digest := schema.Defs.Digest
		if digest.MinLength != 64 || digest.MaxLength != 64 || digest.Pattern != "^[a-f0-9]{64}$" {
			t.Fatalf("%s: unexpected SHA-256 contract %+v", path, digest)
		}
	}
	canonical := strings.Repeat("a", 64)
	for _, tc := range []struct {
		name  string
		value string
		valid bool
	}{
		{"canonical", canonical, true},
		{"lf", canonical + "\n", false},
		{"crlf", canonical + "\r\n", false},
		{"short", canonical[:63], false},
		{"prefixed", "sha256:" + canonical, false},
		{"uppercase", strings.ToUpper(canonical), false},
		{"space", canonical + " ", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			encoded, err := json.Marshal(tc.value)
			if err != nil {
				t.Fatal(err)
			}
			original := exampleSubmission()
			raw := bytes.Replace(original, []byte("\"plan_hash\":\""+canonical+"\""), append([]byte("\"plan_hash\":"), encoded...), 1)
			if !tc.valid && bytes.Equal(raw, original) {
				t.Fatal("submission fixture did not change")
			}
			_, parseErr := ParseActionSubmission(raw)
			if (parseErr == nil) != tc.valid {
				t.Fatalf("submission parse: %v", parseErr)
			}
			_, digestErr := SubmissionDigest(raw)
			if (digestErr == nil) != tc.valid {
				t.Fatalf("submission digest: %v", digestErr)
			}
			for _, field := range []string{"plan", "capability", "tool-binding"} {
				a := validActionRequest()
				switch field {
				case "plan":
					a.PlanHash = tc.value
				case "capability":
					a.Capability.ContractSHA256 = tc.value
				case "tool-binding":
					a.ToolBindingDigest = tc.value
				}
				_, hashErr := ActionHash(a)
				if (hashErr == nil) != tc.valid {
					t.Fatalf("resolved %s hash: %v", field, hashErr)
				}
			}
		})
	}
}
