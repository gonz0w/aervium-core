// SPDX-License-Identifier: BSD-3-Clause
package queryapi

import (
	"bytes"
	"github.com/gonz0w/aervium-core/internal/identity"
	"github.com/gonz0w/aervium-core/internal/sigv4"
	"io"
	"net/http"
	"strings"
)

// CallerIdentityReader is the fixed durable STS operation. Implementations must
// commit their current-state decision and result audit before returning success.
// This interface does not supply a callback, transaction, or native admission.
type CallerIdentityReader interface {
	GetCallerIdentity(*http.Request, [16]byte) (sigv4.Principal, *sigv4.Error)
}

func NewDurableSTSRead(reader CallerIdentityReader) (*Handler, error) {
	if reader == nil {
		return nil, apiError("InvalidConfiguration", "A durable reader is required.", 500)
	}
	return &Handler{config: Config{Verifier: sigv4.Verifier{Service: "sts"}}, reader: reader, slots: make(chan struct{}, 64), counters: newCounters("sts")}, nil
}

// ParseCallerIdentity performs bounded public syntax admission only, before an
// account transaction. No credential, clock, policy or successful audit proof is
// returned. Authentication still verifies the exact original request/body.
func ParseCallerIdentity(r *http.Request) ([]byte, *sigv4.Error) {
	if r == nil || r.URL == nil {
		return nil, apiError("InvalidParameterValue", "The request is invalid.", 400)
	}
	if r.Method != "GET" && r.Method != "POST" {
		return nil, apiError("InvalidParameterValue", "Only GET and POST are supported.", 400)
	}
	if r.URL.Path != "/" || r.URL.RawPath != "" || r.URL.Fragment != "" {
		return nil, apiError("InvalidParameterValue", "Only the root Query endpoint is supported.", 400)
	}
	n := len(r.Host) + len(r.RequestURI)
	for k, vs := range r.Header {
		for _, v := range vs {
			n += len(k) + len(v) + 4
			if n > MaxHeaderBytes {
				return nil, apiError("InvalidParameterValue", "The request exceeds the size limit.", 413)
			}
		}
	}
	if n > MaxHeaderBytes || len(r.URL.RawQuery) > MaxHeaderBytes || r.ContentLength > MaxBodyBytes {
		return nil, apiError("InvalidParameterValue", "The request exceeds the size limit.", 413)
	}
	var body []byte
	var e error
	if r.Body != nil {
		body, e = io.ReadAll(io.LimitReader(r.Body, MaxBodyBytes+1))
		if e != nil || len(body) > MaxBodyBytes {
			return nil, apiError("InvalidParameterValue", "The request body is invalid or exceeds the size limit.", 400)
		}
	}
	p, err := decode(r, body)
	if err != nil {
		return nil, err
	}
	if p.Get("Action") != "GetCallerIdentity" {
		return nil, apiError("InvalidAction", "Only GetCallerIdentity is implemented by this durable read source.", 400)
	}
	if p.Get("Version") != "2011-06-15" {
		return nil, apiError("ValidationError", "The API version is unsupported.", 400)
	}
	for name := range p {
		if name != "Action" && name != "Version" {
			return nil, apiError("ValidationError", "An unsupported parameter was supplied.", 400)
		}
	}
	if r.Context().Err() != nil {
		return nil, apiError("RequestExpired", "The request was canceled.", 400)
	}
	return body, nil
}
func (h *Handler) serveDurableIdentity(w http.ResponseWriter, r *http.Request, id string, requestID [16]byte) {
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		h.writeError(w, id, apiError("ServiceUnavailable", "The request limit was reached.", 503))
		return
	}
	if issuer, ok := h.reader.(AssumeRoleIssuer); ok {
		body, parameters, public := ParseDurableSTS(r)
		if public != nil {
			h.writeError(w, id, public)
			return
		}
		// Keep the server-owned original body for its normal close. The replay
		// carries identical request metadata and the exact bounded signed bytes.
		replay := r.Clone(r.Context())
		replay.Body = io.NopCloser(bytes.NewReader(body))
		r = replay
		if parameters.Get("Action") == "AssumeRole" {
			session, public := issuer.AssumeRole(r, requestID)
			if public != nil {
				h.writeError(w, id, public)
				return
			}
			if session == nil {
				h.writeError(w, id, apiError("InternalFailure", "Session handling is unavailable.", 500))
				return
			}
			h.writeXML(w, id, http.StatusOK, assumeResponse{Namespace: "https://sts.amazonaws.com/doc/2011-06-15/", Result: session, Metadata: metadata{RequestID: id}})
			return
		}
	}
	p, e := h.reader.GetCallerIdentity(r, requestID)
	if e != nil {
		h.writeError(w, id, e)
		return
	}
	// No plaintext signing secret enters this response path.
	if len(p.Account) != 12 || p.UserID == "" || p.ARN == "" || !strings.HasPrefix(p.ARN, "arn:aws:") {
		h.writeError(w, id, apiError("InternalFailure", "Identity handling is unavailable.", 500))
		return
	}
	h.writeXML(w, id, http.StatusOK, identityResponse{Namespace: "https://sts.amazonaws.com/doc/2011-06-15/", Result: identityResult{UserID: p.UserID, Account: p.Account, ARN: p.ARN}, Metadata: metadata{RequestID: id}})
}

// AssumeRoleIssuer commits the new session, encrypted signing material and both
// audit phases before exposing a one-time session result.
type AssumeRoleIssuer interface {
	AssumeRole(*http.Request, [16]byte) (*identity.SessionResult, *sigv4.Error)
}
