// SPDX-License-Identifier: BSD-3-Clause
package queryapi

import (
	"io"
	"net/http"
	"net/url"

	"github.com/gonz0w/aervium-core/internal/identity"
	"github.com/gonz0w/aervium-core/internal/sigv4"
)

// IAMExecutor returns only after the original identity/audit transaction has
// positively committed. A supplied response is not native admission authority.
type IAMExecutor interface {
	ExecuteIAM(*http.Request, [16]byte) (string, identity.Result, *sigv4.Error)
}

func NewDurableIAM(executor IAMExecutor) (*Handler, error) {
	if executor == nil {
		return nil, apiError("InvalidConfiguration", "A durable executor is required.", 500)
	}
	return &Handler{config: Config{Verifier: sigv4.Verifier{Service: "iam"}}, iam: executor, slots: make(chan struct{}, 64), counters: newCounters("iam")}, nil
}

// ParseDurableIAM bounds public syntax before SQL admission. Authentication
// still verifies the original request and these exact body bytes inside custody.
func ParseDurableIAM(r *http.Request) ([]byte, url.Values, *sigv4.Error) {
	return parseDurableRequest(r, "iam")
}
func ParseDurableSTS(r *http.Request) ([]byte, url.Values, *sigv4.Error) {
	return parseDurableRequest(r, "sts")
}
func parseDurableRequest(r *http.Request, service string) ([]byte, url.Values, *sigv4.Error) {
	if r == nil || r.URL == nil || r.Method != "GET" && r.Method != "POST" || r.URL.Path != "/" || r.URL.RawPath != "" || r.URL.Fragment != "" {
		return nil, nil, apiError("InvalidParameterValue", "The Query request is invalid.", 400)
	}
	n := len(r.Host) + len(r.RequestURI)
	for k, vs := range r.Header {
		for _, v := range vs {
			n += len(k) + len(v) + 4
			if n > MaxHeaderBytes {
				return nil, nil, apiError("InvalidParameterValue", "The request exceeds the size limit.", 413)
			}
		}
	}
	if n > MaxHeaderBytes || len(r.URL.RawQuery) > MaxHeaderBytes || r.ContentLength > MaxBodyBytes {
		return nil, nil, apiError("InvalidParameterValue", "The request exceeds the size limit.", 413)
	}
	var body []byte
	var e error
	if r.Body != nil {
		body, e = io.ReadAll(io.LimitReader(r.Body, MaxBodyBytes+1))
		if e != nil || len(body) > MaxBodyBytes {
			return nil, nil, apiError("InvalidParameterValue", "The body is invalid or exceeds the size limit.", 400)
		}
	}
	p, public := decode(r, body)
	if public != nil {
		return nil, nil, public
	}
	version := "2010-05-08"
	if service == "sts" {
		version = "2011-06-15"
	}
	if p.Get("Version") != version {
		return nil, nil, apiError("ValidationError", "The API version is unsupported.", 400)
	}
	action := p.Get("Action")
	if service == "iam" && (action == "AssumeRole" || !identity.Supported(action)) || service == "sts" && action != "AssumeRole" && action != "GetCallerIdentity" {
		return nil, nil, apiError("InvalidAction", "The requested action is unsupported.", 400)
	}
	if action != "GetCallerIdentity" {
		if public = identity.ValidateRequest(action, p); public != nil {
			return nil, nil, public
		}
	}
	if r.Context().Err() != nil {
		return nil, nil, apiError("RequestExpired", "The request was canceled.", 400)
	}
	return body, p, nil
}

func (h *Handler) serveDurableIAM(w http.ResponseWriter, r *http.Request, id string, requestID [16]byte) {
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		h.writeError(w, id, apiError("ServiceUnavailable", "The request limit was reached.", 503))
		return
	}
	action, value, public := h.iam.ExecuteIAM(r, requestID)
	if public != nil {
		h.writeError(w, id, public)
		return
	}
	if action == "AssumeRole" || !identity.Supported(action) {
		h.writeError(w, id, apiError("InternalFailure", "Durable response routing is unavailable.", 500))
		return
	}
	h.writeIAM(w, id, action, value)
}
