package main

// redact.go — credential-safe output. The decrypted stream carries live session
// tokens, so by default we never print a secret in the clear. Three rules, in
// order of how secrets actually leak:
//
//  1. Sensitive header *names* (authorization, cookie, x-api-key, …) → mask the
//     whole value.
//  2. Token-*shaped* values in any header or body (JWTs, Bearer tokens,
//     sk-ant-/sk-/ghp_/AKIA/AIza/xox… keys) → mask just the match, leaving the
//     surrounding prompt text intact.
//  3. JSON credential fields ("token":"…", "api_key":"…", …) in bodies → mask the
//     value.
//
// Each mask is a truncated SHA-256 fingerprint, not a blank: the same token is
// recognisable across flows (so traffic stays correlatable and auditable) while
// the secret itself is non-recoverable. `-no-redact` opts out for authorised
// debugging.

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"strings"
)

type Redactor struct{ reveal bool }

func NewRedactor(reveal bool) *Redactor { return &Redactor{reveal: reveal} }

// Header names whose entire value is a credential.
var sensitiveHeaders = map[string]bool{
	"authorization": true, "proxy-authorization": true, "authentication": true,
	"cookie": true, "set-cookie": true,
	"x-api-key": true, "api-key": true, "apikey": true,
	"anthropic-api-key": true, "openai-api-key": true, "x-goog-api-key": true,
	"x-auth-token": true, "x-amz-security-token": true, "x-csrf-token": true,
}

type secretPattern struct {
	kind string
	re   *regexp.Regexp
}

// Provider key shapes, most-specific first (sk-ant- must beat the generic sk-).
var secretPatterns = []secretPattern{
	{"jwt", regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)},
	{"anthropic-key", regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]{20,}`)},
	{"openai-key", regexp.MustCompile(`sk-(?:proj-)?[A-Za-z0-9_-]{20,}`)},
	{"github-token", regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}`)},
	{"google-key", regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`)},
	{"google-oauth", regexp.MustCompile(`ya29\.[A-Za-z0-9_-]{20,}`)},
	{"aws-access-key", regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{"slack-token", regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`)},
}

var (
	bearerRe = regexp.MustCompile(`(?i)(bearer\s+)([A-Za-z0-9._~+/=-]{8,})`)
	// "field": "value" for credential-named JSON fields. The optional \\? before
	// each quote also matches *escaped* JSON ( \"token\":\"…\" ), which is how
	// secrets show up inside SSE frames and nested JSON strings.
	jsonSecretRe = regexp.MustCompile(
		`(?i)(\\?"(?:pass(?:word)?|token|secret|api[_-]?key|access_token|refresh_token|client_secret|session(?:[_-]?id)?|authorization)\\?"\s*:\s*\\?")([^"\\]{4,})(\\?")`)
)

func fingerprint(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4]) // 8 hex chars: collision-safe for correlation
}

func mark(kind, secret string) string {
	return "‹redacted:" + kind + " sha256=" + fingerprint(secret) + " len=" + itoaInt(len(secret)) + "›"
}

// Header masks one header field's value.
func (r *Redactor) Header(name, value string) string {
	if r.reveal || value == "" {
		return value
	}
	if sensitiveHeaders[strings.ToLower(name)] {
		return mark("credential", value)
	}
	return r.scan(value)
}

// Body masks credentials inside a decrypted request/response body while leaving
// the readable payload (the prompt, the model's reply) intact.
func (r *Redactor) Body(b []byte) []byte {
	if r.reveal || len(b) == 0 {
		return b
	}
	s := jsonSecretRe.ReplaceAllStringFunc(string(b), func(m string) string {
		g := jsonSecretRe.FindStringSubmatch(m)
		return g[1] + mark("json-secret", g[2]) + g[3]
	})
	return []byte(r.scan(s))
}

// scan masks token-shaped substrings anywhere in s.
func (r *Redactor) scan(s string) string {
	s = bearerRe.ReplaceAllStringFunc(s, func(m string) string {
		g := bearerRe.FindStringSubmatch(m)
		return g[1] + mark("bearer-token", g[2])
	})
	for _, p := range secretPatterns {
		s = p.re.ReplaceAllStringFunc(s, func(m string) string { return mark(p.kind, m) })
	}
	return s
}
