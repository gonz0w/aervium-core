// SPDX-License-Identifier: BSD-3-Clause
// Package sigv4 verifies the restricted header-based IAM/STS signing contract.
package sigv4

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Principal is server-resolved identity, never request-supplied identity data.
type Principal struct {
	RoleID               string // Nonempty only for a server-issued role session.
	CredentialGeneration uint64 // Server-resolved allocation generation.
	CredentialID         string // Verified signing-key binding for atomic state revalidation.
	Account              string
	UserID               string
	ARN                  string
}

// Credential belongs to one principal. Temporary keys require a bound token.
// Signing secrets must not be logged or serialized.
type Credential struct {
	Principal Principal
	Secret    string
	Active    bool
	Temporary bool
	TokenHash [sha256.Size]byte
	Expires   time.Time
}

type Lookup func(context.Context, string) (Credential, bool)

type Verifier struct {
	Service string
	Region  string
	Host    string
	Account string
	Lookup  Lookup
	Clock   func() time.Time
}

// Error describes a public, redacted Query authentication failure.
type Error struct {
	Code    string
	Message string
	Status  int
}

func (e *Error) Error() string { return e.Code }

func failure(code, message string, status int) *Error {
	return &Error{Code: code, Message: message, Status: status}
}

type authorization struct {
	keyID, date, region, service, scope, signature string
	headers                                        []string
}

// Verify authenticates the original request/body before Query decoding.
func (v Verifier) Verify(r *http.Request, body []byte) (Principal, *Error) {
	var empty Principal
	if v.Lookup == nil || v.Clock == nil || v.Host == "" || v.Account == "" {
		return empty, failure("InternalFailure", "Authentication is unavailable.", 500)
	}
	if r.Host != v.Host || r.URL == nil || r.URL.Path != "/" || r.URL.RawPath != "" || r.URL.Fragment != "" {
		return empty, failure("SignatureDoesNotMatch", "The request signature is invalid.", 403)
	}
	for _, name := range []string{"authorization", "x-amz-date", "x-amz-security-token", "x-amz-content-sha256", "host"} {
		if len(headerValues(r.Header, name)) > 1 || (name == "host" && len(headerValues(r.Header, name)) != 0) {
			return empty, failure("IncompleteSignature", "Authentication headers are ambiguous.", 400)
		}
	}
	authValues := headerValues(r.Header, "authorization")
	if len(authValues) != 1 || authValues[0] == "" {
		return empty, failure("MissingAuthenticationToken", "Signed credentials are required.", 403)
	}
	auth, ok := parseAuthorization(authValues[0])
	if !ok {
		return empty, failure("IncompleteSignature", "The authorization header is invalid.", 400)
	}
	if auth.region != v.Region || auth.service != v.Service {
		return empty, failure("SignatureDoesNotMatch", "The signing scope is invalid.", 403)
	}
	signed := make(map[string]bool, len(auth.headers))
	for _, name := range auth.headers {
		signed[name] = true
	}
	if !signed["host"] || !signed["x-amz-date"] {
		return empty, failure("IncompleteSignature", "Host and request date must be signed.", 400)
	}
	dateValues := headerValues(r.Header, "x-amz-date")
	if len(dateValues) != 1 {
		return empty, failure("IncompleteSignature", "A request date is required.", 400)
	}
	date, err := time.Parse("20060102T150405Z", dateValues[0])
	if err != nil || dateValues[0][:min(8, len(dateValues[0]))] != auth.date {
		return empty, failure("IncompleteSignature", "The request date is invalid.", 400)
	}
	now := v.Clock().UTC()
	if date.Before(now.Add(-15*time.Minute)) || date.After(now.Add(15*time.Minute)) {
		return empty, failure("RequestExpired", "The request date is outside the accepted window.", 400)
	}
	credential, exists := v.Lookup(r.Context(), auth.keyID)
	if !exists || !credential.Active || credential.Secret == "" || credential.Principal.Account != v.Account || credential.Principal.UserID == "" || credential.Principal.ARN == "" {
		return empty, failure("UnrecognizedClientException", "The supplied credentials are invalid.", 403)
	}
	if credential.Temporary && (credential.Expires.IsZero() || !now.Before(credential.Expires)) {
		return empty, failure("ExpiredTokenException", "The supplied session has expired.", 403)
	}
	tokens := headerValues(r.Header, "x-amz-security-token")
	if credential.Temporary {
		if len(tokens) != 1 || tokens[0] == "" || !signed["x-amz-security-token"] {
			return empty, failure("UnrecognizedClientException", "A signed session token is required.", 403)
		}
		tokenHash := sha256.Sum256([]byte(tokens[0]))
		if subtle.ConstantTimeCompare(tokenHash[:], credential.TokenHash[:]) != 1 {
			return empty, failure("UnrecognizedClientException", "The supplied session token is invalid.", 403)
		}
	} else if len(tokens) != 0 {
		return empty, failure("UnrecognizedClientException", "The supplied session token is invalid.", 403)
	}
	for name := range r.Header {
		lower := strings.ToLower(name)
		if strings.HasPrefix(lower, "x-amz-") && !signed[lower] {
			return empty, failure("IncompleteSignature", "AWS request headers must be signed.", 400)
		}
	}
	payloadHash := sha256.Sum256(body)
	payloadHex := hex.EncodeToString(payloadHash[:])
	if hashes := headerValues(r.Header, "x-amz-content-sha256"); len(hashes) == 1 && hashes[0] != payloadHex {
		return empty, failure("SignatureDoesNotMatch", "The payload hash is invalid.", 403)
	}
	query, valid := canonicalQuery(r.URL.RawQuery)
	if !valid {
		return empty, failure("InvalidQueryParameter", "The query string is invalid.", 400)
	}
	headers, valid := canonicalHeaders(r, auth.headers)
	if !valid {
		return empty, failure("IncompleteSignature", "A signed header is invalid or absent.", 400)
	}
	canonical := strings.Join([]string{r.Method, "/", query, headers, strings.Join(auth.headers, ";"), payloadHex}, "\n")
	canonicalHash := sha256.Sum256([]byte(canonical))
	toSign := strings.Join([]string{"AWS4-HMAC-SHA256", dateValues[0], auth.scope, hex.EncodeToString(canonicalHash[:])}, "\n")
	key := mac([]byte("AWS4"+credential.Secret), auth.date)
	key = mac(key, auth.region)
	key = mac(key, auth.service)
	key = mac(key, "aws4_request")
	expected := mac(key, toSign)
	supplied, err := hex.DecodeString(auth.signature)
	if err != nil || !hmac.Equal(expected, supplied) {
		return empty, failure("SignatureDoesNotMatch", "The request signature is invalid.", 403)
	}
	principal := credential.Principal
	principal.CredentialID = auth.keyID
	return principal, nil
}

func parseAuthorization(value string) (authorization, bool) {
	var a authorization
	if !strings.HasPrefix(value, "AWS4-HMAC-SHA256 ") || strings.ContainsAny(value, "\r\n") {
		return a, false
	}
	parts := strings.Split(strings.TrimPrefix(value, "AWS4-HMAC-SHA256 "), ",")
	if len(parts) != 3 {
		return a, false
	}
	fields := make(map[string]string, 3)
	for _, part := range parts {
		name, val, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok || fields[name] != "" || val == "" || strings.ContainsAny(val, " \t") {
			return a, false
		}
		fields[name] = val
	}
	credential := strings.Split(fields["Credential"], "/")
	if len(credential) != 5 || credential[0] == "" || len(credential[1]) != 8 || credential[2] == "" || credential[3] == "" || credential[4] != "aws4_request" {
		return a, false
	}
	a.keyID, a.date, a.region, a.service = credential[0], credential[1], credential[2], credential[3]
	a.scope = strings.Join(credential[1:], "/")
	a.signature = fields["Signature"]
	if len(a.signature) != 64 || strings.ToLower(a.signature) != a.signature {
		return a, false
	}
	if _, err := hex.DecodeString(a.signature); err != nil {
		return a, false
	}
	a.headers = strings.Split(fields["SignedHeaders"], ";")
	for i, name := range a.headers {
		if name == "" || strings.ToLower(name) != name || (i > 0 && name <= a.headers[i-1]) {
			return a, false
		}
		for _, char := range name {
			if !(char >= 'a' && char <= 'z') && !(char >= '0' && char <= '9') && char != '-' {
				return a, false
			}
		}
	}
	return a, true
}

func headerValues(headers http.Header, name string) []string {
	var values []string
	for key, vals := range headers {
		if strings.EqualFold(key, name) {
			values = append(values, vals...)
		}
	}
	return values
}

func canonicalHeaders(r *http.Request, names []string) (string, bool) {
	var result strings.Builder
	for _, name := range names {
		values := headerValues(r.Header, name)
		switch name {
		case "host":
			values = []string{r.Host}
		case "content-length":
			if r.ContentLength < 0 {
				return "", false
			}
			values = []string{strconv.FormatInt(r.ContentLength, 10)}
		}
		if len(values) == 0 {
			return "", false
		}
		for i, value := range values {
			if strings.ContainsAny(value, "\r\n") {
				return "", false
			}
			value = strings.TrimSpace(value)
			for strings.Contains(value, "  ") {
				value = strings.ReplaceAll(value, "  ", " ")
			}
			values[i] = value
		}
		result.WriteString(name + ":" + strings.Join(values, ",") + "\n")
	}
	return result.String(), true
}

func canonicalQuery(raw string) (string, bool) {
	values, err := url.ParseQuery(raw)
	if err != nil {
		return "", false
	}
	type pair struct{ name, value string }
	var pairs []pair
	for name, entries := range values {
		for _, value := range entries {
			pairs = append(pairs, pair{uriEncode(name), uriEncode(value)})
		}
	}
	// Sort names independently of the '=' delimiter: a key precedes every
	// longer key with that prefix, including names containing '-' or escapes.
	sort.Slice(pairs, func(i, j int) bool {
		if pairs[i].name != pairs[j].name {
			return pairs[i].name < pairs[j].name
		}
		return pairs[i].value < pairs[j].value
	})
	encoded := make([]string, len(pairs))
	for i, p := range pairs {
		encoded[i] = p.name + "=" + p.value
	}
	return strings.Join(encoded, "&"), true
}

func uriEncode(value string) string {
	const digits = "0123456789ABCDEF"
	var encoded strings.Builder
	for i := 0; i < len(value); i++ {
		c := value[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("-_.~", rune(c)) {
			encoded.WriteByte(c)
		} else {
			encoded.WriteByte('%')
			encoded.WriteByte(digits[c>>4])
			encoded.WriteByte(digits[c&15])
		}
	}
	return encoded.String()
}

func mac(key []byte, value string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(value))
	return h.Sum(nil)
}
