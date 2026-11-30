package action

import (
	"encoding/json"
	"strings"
	"testing"
)

func validMetadataFixture() (string, map[string]any) {
	return "datahub-source." + strings.Repeat("a", 64), map[string]any{
		"dataset_urn":       "urn:li:dataset:(urn:li:dataPlatform:postgres,finance.finance.sales,PROD)",
		"snapshot_digest":   "sha256:" + strings.Repeat("b", 64),
		"candidate_digest":  "sha256:" + strings.Repeat("c", 64),
		"enrollment_digest": "sha256:" + strings.Repeat("d", 64),
	}
}

func TestMetadataCaptureContract(t *testing.T) {
	resource, args := validMetadataFixture()
	raw, _ := json.Marshal(args)
	if err := validateMetadataCapture("0.1.0", resource, raw); err != nil {
		t.Fatal(err)
	}
}

func TestMetadataCaptureRejectsInvalidScope(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*string, *string, map[string]any)
	}{
		{"version", func(v, r *string, a map[string]any) { *v = "0.2.0" }},
		{"resource", func(v, r *string, a map[string]any) { *r = "datahub-source/finance-a" }},
		{"resource uppercase", func(v, r *string, a map[string]any) { *r = "datahub-source." + strings.Repeat("A", 64) }},
		{"resource oversized", func(v, r *string, a map[string]any) { *r += "0" }},
		{"extra token", func(v, r *string, a map[string]any) { a["token"] = "secret" }},
		{"extra tenant", func(v, r *string, a map[string]any) { a["tenant_id"] = "forged" }},
		{"missing digest", func(v, r *string, a map[string]any) { delete(a, "snapshot_digest") }},
		{"wrong type", func(v, r *string, a map[string]any) { a["candidate_digest"] = true }},
		{"null", func(v, r *string, a map[string]any) { a["enrollment_digest"] = nil }},
		{"unprefixed digest", func(v, r *string, a map[string]any) { a["snapshot_digest"] = strings.Repeat("b", 64) }},
		{"uppercase digest", func(v, r *string, a map[string]any) { a["snapshot_digest"] = "sha256:" + strings.Repeat("B", 64) }},
		{"invalid urn", func(v, r *string, a map[string]any) { a["dataset_urn"] = "urn:li:chart:foo" }},
		{"control in urn", func(v, r *string, a map[string]any) { a["dataset_urn"] = "urn:li:dataset:(a\nb)" }},
		{"oversized utf8 urn", func(v, r *string, a map[string]any) {
			a["dataset_urn"] = "urn:li:dataset:(" + strings.Repeat("界", 683) + ")"
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			version, resource := "0.1.0", ""
			resource, args := validMetadataFixture()
			tc.edit(&version, &resource, args)
			raw, _ := json.Marshal(args)
			if err := validateMetadataCapture(version, resource, raw); err == nil {
				t.Fatal("invalid metadata capture scope accepted")
			}
		})
	}
}
