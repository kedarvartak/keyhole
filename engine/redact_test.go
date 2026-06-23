package main

import (
	"strings"
	"testing"
)

func TestRedactHeader(t *testing.T) {
	r := NewRedactor(false)

	// sensitive name → masked, secret gone, fingerprint + length kept.
	got := r.Header("authorization", "Bearer sk-ant-abcdefghijklmnopqrstuvwxyz0123")
	if strings.Contains(got, "abcdef") || !strings.Contains(got, "sha256=") || !strings.Contains(got, "len=") {
		t.Fatalf("authorization not safely redacted: %q", got)
	}

	// non-sensitive name but token-shaped value → still caught.
	got = r.Header("x-trace", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefgh")
	if !strings.Contains(got, "redacted:jwt") {
		t.Fatalf("jwt in arbitrary header not caught: %q", got)
	}

	// ordinary header untouched.
	if got := r.Header("content-type", "application/json"); got != "application/json" {
		t.Fatalf("benign header altered: %q", got)
	}

	// reveal mode passes through.
	if got := NewRedactor(true).Header("authorization", "Bearer secret"); got != "Bearer secret" {
		t.Fatalf("reveal mode redacted: %q", got)
	}
}

func TestRedactBody(t *testing.T) {
	r := NewRedactor(false)
	body := `{"prompt":"hello","access_token":"ya29.supersecretvalue1234567"}`
	out := string(r.Body([]byte(body)))
	if strings.Contains(out, "supersecretvalue") {
		t.Fatalf("body secret leaked: %q", out)
	}
	if !strings.Contains(out, `"prompt":"hello"`) {
		t.Fatalf("prompt text was mangled: %q", out)
	}
	if !strings.Contains(out, "redacted:json-secret") {
		t.Fatalf("json secret not marked: %q", out)
	}

	// escaped JSON inside an SSE frame (the response leak we hit end to end).
	sse := `data: {"echo":"{\"access_token\":\"ya29.super-secret-oauth-value-12345\"}"}`
	out = string(r.Body([]byte(sse)))
	if strings.Contains(out, "super-secret-oauth-value") {
		t.Fatalf("escaped-JSON secret leaked: %q", out)
	}
}

// Same secret must fingerprint identically (correlatable across flows).
func TestFingerprintStable(t *testing.T) {
	if fingerprint("token-abc") != fingerprint("token-abc") {
		t.Fatal("fingerprint not deterministic")
	}
	if fingerprint("token-abc") == fingerprint("token-xyz") {
		t.Fatal("distinct secrets share a fingerprint")
	}
}
