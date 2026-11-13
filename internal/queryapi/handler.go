// SPDX-License-Identifier: BSD-3-Clause
// Package queryapi implements the first bounded IAM/STS Query endpoint slice.
package queryapi

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/gonz0w/aervium-core/internal/identity"
	"github.com/gonz0w/aervium-core/internal/sigv4"
)

const MaxBodyBytes = 1 << 20
const MaxHeaderBytes = 16 << 10

type Config struct {
	Verifier sigv4.Verifier
	Audit    io.Writer
	Identity *identity.Store
}

type Handler struct {
	config   Config
	reader   CallerIdentityReader
	iam      IAMExecutor
	counters *counterState
	slots    chan struct{}
	audit    sync.Mutex
}

func New(config Config) (*Handler, error) {
	if (config.Verifier.Service != "iam" && config.Verifier.Service != "sts") || config.Audit == nil || config.Verifier.Clock == nil || config.Verifier.Lookup == nil || config.Verifier.Host == "" || config.Verifier.Region == "" || config.Verifier.Account == "" {
		return nil, &sigv4.Error{Code: "InvalidConfiguration", Message: "An explicit service, clock, credential lookup and audit sink are required.", Status: 500}
	}
	return &Handler{config: config, slots: make(chan struct{}, 64), counters: newCounters(config.Verifier.Service)}, nil
}

type auditEvent struct {
	Time        time.Time `json:"time"`
	RequestID   string    `json:"request_id"`
	Service     string    `json:"service"`
	Action      string    `json:"action"`
	Account     string    `json:"account"`
	PrincipalID string    `json:"principal_id,omitempty"`
	Result      string    `json:"result"`
	Code        string    `json:"code,omitempty"`
	ResourceID  string    `json:"resource_id,omitempty"`
	Phase       string    `json:"phase,omitempty"`
	LatencyUS   int64     `json:"latency_us"`
}

// ServeHealth shares the Query listener's bounded handler pool. Operator polls
// are deliberately excluded from Query counters and credential-bearing audit.
func (h *Handler) ServeHealth(w http.ResponseWriter, r *http.Request, health http.Handler) {
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
		health.ServeHTTP(w, r)
	default:
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("{\"error\":\"the request limit was reached\"}\n"))
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	action, outcome := "unknown", "InternalFailure"
	defer func() { h.counters.observe(action, outcome, time.Since(started)) }()
	var randomID [16]byte
	if _, err := rand.Read(randomID[:]); err != nil {
		h.writeError(w, "", apiError("InternalFailure", "Request handling is unavailable.", 500))
		return
	}
	id := hex.EncodeToString(randomID[:])
	if h.iam != nil {
		h.serveDurableIAM(w, r, id, randomID)
		return
	}
	if h.reader != nil {
		h.serveDurableIdentity(w, r, id, randomID)
		return
	}
	var principal sigv4.Principal
	finishError := func(e *sigv4.Error) {
		if !h.record(id, action, principal, e.Code, started) {
			e = apiError("InternalFailure", "Audit is unavailable.", 500)
		}
		outcome = e.Code
		h.writeError(w, id, e)
	}
	defer func() {
		if recover() != nil {
			finishError(apiError("InternalFailure", "Request handling failed.", 500))
		}
	}()
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		finishError(apiError("ServiceUnavailable", "The request limit was reached.", 503))
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		finishError(apiError("InvalidParameterValue", "Only GET and POST are supported.", 400))
		return
	}
	if r.URL == nil || r.URL.Path != "/" || r.URL.RawPath != "" || r.URL.Fragment != "" {
		finishError(apiError("InvalidParameterValue", "Only the root Query endpoint is supported.", 400))
		return
	}
	headerBytes := len(r.Host) + len(r.RequestURI)
	for name, values := range r.Header {
		for _, value := range values {
			headerBytes += len(name) + len(value) + 4
		}
	}
	if headerBytes > MaxHeaderBytes || len(r.URL.RawQuery) > MaxHeaderBytes || r.ContentLength > MaxBodyBytes {
		finishError(apiError("InvalidParameterValue", "The request exceeds the size limit.", 413))
		return
	}
	var body []byte
	if r.Body != nil {
		var err error
		body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBodyBytes))
		if err != nil {
			finishError(apiError("InvalidParameterValue", "The request body is invalid or exceeds the size limit.", 400))
			return
		}
	}
	var authError *sigv4.Error
	principal, authError = h.config.Verifier.Verify(r, body)
	if authError != nil {
		finishError(authError)
		return
	}
	parameters, decodeError := decode(r, body)
	if decodeError != nil {
		finishError(decodeError)
		return
	}
	if r.Context().Err() != nil {
		finishError(apiError("RequestExpired", "The request was canceled.", 400))
		return
	}
	requested := parameters.Get("Action")
	admit := func(phase, resourceID string) bool {
		return h.recordPhase(id, action, principal, "", phase, resourceID, started)
	}
	if h.config.Verifier.Service == "iam" {
		if requested == "AssumeRole" || !identity.Supported(requested) || h.config.Identity == nil {
			action = "unsupported"
			finishError(apiError("InvalidAction", "The requested action is not implemented in this slice.", 400))
			return
		}
		action = requested
		if parameters.Get("Version") != "2010-05-08" {
			finishError(apiError("ValidationError", "The API version is unsupported.", 400))
			return
		}
		result, err := h.config.Identity.Execute(r.Context(), principal, action, parameters, admit)
		if err != nil {
			finishError(err)
			return
		}
		h.writeIAM(w, id, action, result)
		outcome = ""
		return
	}
	if requested != "GetCallerIdentity" && requested != "AssumeRole" {
		action = "unsupported"
		finishError(apiError("InvalidAction", "The requested action is not implemented in this slice.", 400))
		return
	}
	action = requested
	if parameters.Get("Version") != "2011-06-15" {
		finishError(apiError("ValidationError", "The API version is unsupported.", 400))
		return
	}
	if action == "AssumeRole" {
		if h.config.Identity == nil {
			finishError(apiError("InvalidAction", "Sessions are unavailable.", 400))
			return
		}
		result, err := h.config.Identity.Execute(r.Context(), principal, action, parameters, admit)
		if err != nil {
			finishError(err)
			return
		}
		h.writeXML(w, id, 200, assumeResponse{Namespace: "https://sts.amazonaws.com/doc/2011-06-15/", Result: result.Session, Metadata: metadata{RequestID: id}})
		outcome = ""
		return
	}
	if h.config.Identity != nil {
		if err := h.config.Identity.CallerIdentity(r.Context(), principal, admit); err != nil {
			finishError(err)
			return
		}
	} else if !admit("result", auditPrincipalID(principal)) {
		h.writeError(w, id, apiError("InternalFailure", "Audit is unavailable.", 500))
		return
	}
	response := identityResponse{
		Namespace: "https://sts.amazonaws.com/doc/2011-06-15/",
		Result:    identityResult{UserID: principal.UserID, Account: principal.Account, ARN: principal.ARN},
		Metadata:  metadata{RequestID: id},
	}
	h.writeXML(w, id, http.StatusOK, response)
	outcome = ""
}

func decode(r *http.Request, body []byte) (url.Values, *sigv4.Error) {
	raw := r.URL.RawQuery
	if r.Method == http.MethodPost {
		if raw != "" {
			return nil, apiError("ValidationError", "POST URL and body parameters cannot be mixed.", 400)
		}
		var contents []string
		for name, values := range r.Header {
			if strings.EqualFold(name, "content-type") {
				contents = append(contents, values...)
			}
		}
		if len(contents) != 1 {
			return nil, apiError("ValidationError", "A single form Content-Type is required.", 400)
		}
		media, attrs, err := mime.ParseMediaType(contents[0])
		if err != nil || media != "application/x-www-form-urlencoded" || (attrs["charset"] != "" && !strings.EqualFold(attrs["charset"], "utf-8")) {
			return nil, apiError("ValidationError", "Only UTF-8 form parameters are supported.", 400)
		}
		raw = string(body)
	} else if len(body) != 0 {
		return nil, apiError("ValidationError", "GET request bodies are unsupported.", 400)
	}
	parameters, err := url.ParseQuery(raw)
	if err != nil {
		return nil, apiError("InvalidQueryParameter", "Query parameters are malformed.", 400)
	}
	for name, values := range parameters {
		if (name != "Action" && name != "Version" && !identity.FieldSupported(parameters.Get("Action"), name)) || len(values) != 1 || values[0] == "" && !(parameters.Get("Action") == "CreateRole" && name == "Description") || !utf8.ValidString(values[0]) {
			return nil, apiError("ValidationError", "A parameter is ambiguous or unsupported.", 400)
		}
	}
	if parameters.Get("Action") == "" {
		return nil, apiError("MissingAction", "An Action parameter is required.", 400)
	}
	if parameters.Get("Version") == "" {
		return nil, apiError("MissingParameter", "A Version parameter is required.", 400)
	}
	return parameters, nil
}

func apiError(code, message string, status int) *sigv4.Error {
	return &sigv4.Error{Code: code, Message: message, Status: status}
}

func (h *Handler) record(id, action string, principal sigv4.Principal, code string, started time.Time) bool {
	return h.recordPhase(id, action, principal, code, "result", "", started)
}

func auditPrincipalID(principal sigv4.Principal) string {
	// Role session names are caller-controlled; the immutable role ID is safe.
	if principal.RoleID != "" {
		return principal.RoleID
	}
	return principal.UserID
}
func (h *Handler) recordPhase(id, action string, principal sigv4.Principal, code, phase, resourceID string, started time.Time) (accepted bool) {
	defer func() {
		if recover() != nil {
			accepted = false
		}
	}()
	result := "success"
	if phase == "attempt" {
		result = "attempt"
	}
	if code != "" {
		result = "error"
	}
	event := auditEvent{Time: h.config.Verifier.Clock().UTC(), RequestID: id, Service: h.config.Verifier.Service,
		Action: action, Account: h.config.Verifier.Account, PrincipalID: auditPrincipalID(principal), Result: result,
		Code: code, Phase: phase, ResourceID: resourceID, LatencyUS: time.Since(started).Microseconds()}
	h.audit.Lock()
	defer h.audit.Unlock()
	data, err := json.Marshal(event)
	if err != nil {
		return false
	}
	data = append(data, '\n')
	n, err := h.config.Audit.Write(data)
	return err == nil && n == len(data)
}

type metadata struct {
	RequestID string `xml:"RequestId"`
}

type identityResult struct {
	UserID  string `xml:"UserId"`
	Account string `xml:"Account"`
	ARN     string `xml:"Arn"`
}

type identityResponse struct {
	XMLName   xml.Name       `xml:"GetCallerIdentityResponse"`
	Namespace string         `xml:"xmlns,attr"`
	Result    identityResult `xml:"GetCallerIdentityResult"`
	Metadata  metadata       `xml:"ResponseMetadata"`
}

type assumeResponse struct {
	XMLName   xml.Name                `xml:"AssumeRoleResponse"`
	Namespace string                  `xml:"xmlns,attr"`
	Result    *identity.SessionResult `xml:"AssumeRoleResult"`
	Metadata  metadata                `xml:"ResponseMetadata"`
}

type errorBody struct {
	Type    string `xml:"Type"`
	Code    string `xml:"Code"`
	Message string `xml:"Message"`
}

type errorResponse struct {
	XMLName   xml.Name  `xml:"ErrorResponse"`
	Namespace string    `xml:"xmlns,attr"`
	Error     errorBody `xml:"Error"`
	RequestID string    `xml:"RequestId"`
}

func (h *Handler) writeError(w http.ResponseWriter, id string, e *sigv4.Error) {
	errorType := "Sender"
	if e.Status >= 500 {
		errorType = "Receiver"
	}
	namespace := "https://sts.amazonaws.com/doc/2011-06-15/"
	if h.config.Verifier.Service == "iam" {
		namespace = "https://iam.amazonaws.com/doc/2010-05-08/"
	}
	h.writeXML(w, id, e.Status, errorResponse{Namespace: namespace,
		Error: errorBody{Type: errorType, Code: e.Code, Message: e.Message}, RequestID: id})
}

func (h *Handler) writeXML(w http.ResponseWriter, id string, status int, value any) {
	body, err := xml.Marshal(value)
	if err != nil {
		http.Error(w, "Response encoding failed.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Amzn-Requestid", id)
	w.WriteHeader(status)
	_, _ = w.Write(append([]byte(xml.Header), body...))
}
