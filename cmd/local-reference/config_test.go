package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUniqueOperatorConfigKeys(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{`{"tenant":"t","metrics":{"pin":{"operation_id":"o"}}}`, true},
		{`{"tenant":"t","tenant":"other"}`, false},
		{`{"tenant":"t","Tenant":"other"}`, false},
		{`{"a":[{"key":"a","key":"b"}]}`, false},
		{`{"a":[{"key":"a"},{"key":"b"}]}`, true},
		{`{"a":1} {"b":2}`, false},
		{`{"a":`, false},
	} {
		if got := uniqueJSONKeys([]byte(tc.raw)); got != tc.want {
			t.Errorf("unique keys mismatch %s: %t", tc.raw, got)
		}
	}
}

func TestLocalConfigOwnerPrivateFiles(t *testing.T) {
	dir, err := os.MkdirTemp(t.TempDir(), "private-")
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "config.json")
	if err := os.WriteFile(file, []byte(`{"schema":"guard.local-reference.v1","tenant":"tenant","trust_domain":"platform.example"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readConfig(file); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(file, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := readConfig(file); err == nil {
		t.Fatal("public credential config accepted")
	}
	if err := os.Chmod(file, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(file, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readConfig(link); err == nil {
		t.Fatal("symlink config accepted")
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := readConfig(file); err == nil {
		t.Fatal("public config parent accepted")
	}
}
func TestLocalHTTPSRejectsNonlocalOrAmbiguousOrigin(t *testing.T) {
	if !localHTTPS("https://127.0.0.1:8443") {
		t.Fatal("numeric local origin rejected")
	}
	for _, v := range []string{"https://localhost:8443", "http://127.0.0.1:8443", "https://127.0.0.1:8443/path", "https://127.0.0.1:8443?x=1", "https://user@127.0.0.1:8443", "https://127.0.0.1:08443", "https://127.0.0.1:0", "https://127.0.0.2:8443", "https://example.com:8443"} {
		if localHTTPS(v) {
			t.Errorf("nonlocal or ambiguous origin accepted: %s", v)
		}
	}
}
