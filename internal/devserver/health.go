// SPDX-License-Identifier: BSD-3-Clause
package devserver

import (
	"encoding/json"
	"net/http"
	"sync/atomic"

	"github.com/gonz0w/bsdcloud-core/internal/identity"
	"github.com/gonz0w/bsdcloud-core/internal/queryapi"
)

type healthHandler struct {
	query                          *queryapi.Handler
	state                          *identity.Store
	audit                          *synchronizedWriter
	ready                          *atomic.Bool
	account, region, service, host string
}

// Health is the local operator contract, not an AWS operation or Admin API.
type Health struct {
	SchemaVersion int               `json:"schema_version"`
	Account       string            `json:"account"`
	Region        string            `json:"region"`
	Service       string            `json:"service"`
	Ready         bool              `json:"ready"`
	Audit         string            `json:"audit"`
	Objects       identity.Counts   `json:"objects"`
	Counters      queryapi.Counters `json:"counters"`
}

func (h *healthHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL == nil || r.URL.Path != "/health" {
		h.query.ServeHTTP(w, r)
		return
	}
	h.query.ServeHealth(w, r, http.HandlerFunc(h.serveHealth))
}

func (h *healthHandler) serveHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		w.WriteHeader(http.StatusMethodNotAllowed)
		_, _ = w.Write([]byte("{\"error\":\"only GET health is supported\"}\n"))
		return
	}
	if r.Host != h.host || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte("{\"error\":\"invalid health request\"}\n"))
		return
	}
	audit := "unproven"
	switch h.audit.state.Load() {
	case 1:
		audit = "accepted"
	case 2:
		audit = "failed"
	}
	report := Health{SchemaVersion: 1, Account: h.account, Region: h.region, Service: h.service,
		Ready: h.ready.Load() && audit != "failed", Audit: audit, Objects: h.state.Counts(), Counters: h.query.Snapshot()}
	if !report.Ready {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	_ = json.NewEncoder(w).Encode(report)
}
