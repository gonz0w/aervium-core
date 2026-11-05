// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/gonz0w/aervium-console/internal/console"
)

type configuration struct {
	Origin          string `json:"origin"`
	STSOrigin       string `json:"sts_origin"`
	IAMOrigin       string `json:"iam_origin,omitempty"`
	Account         string `json:"account"`
	Environment     string `json:"environment"`
	Listen          string `json:"listen"`
	CAFile          string `json:"ca_file"`
	CertificateFile string `json:"certificate_file"`
	KeyFile         string `json:"key_file"`
}

func decode(data []byte) (configuration, error) {
	var cfg configuration
	if len(data) > 16<<10 {
		return cfg, errors.New("configuration exceeds limit")
	}
	// DisallowUnknownFields alone accepts duplicate keys. Inspect the flat schema
	// before decoding; no duplicate or nested field may select trust inputs.
	d := json.NewDecoder(bytes.NewReader(data))
	t, err := d.Token()
	if err != nil || t != json.Delim('{') {
		return cfg, errors.New("invalid configuration")
	}
	seen := map[string]bool{}
	allowed := map[string]bool{"origin": true, "sts_origin": true, "iam_origin": true, "account": true, "environment": true, "listen": true, "ca_file": true, "certificate_file": true, "key_file": true}
	for d.More() {
		k, err := d.Token()
		if err != nil {
			return cfg, errors.New("invalid configuration")
		}
		name, ok := k.(string)
		if !ok || seen[name] || !allowed[name] {
			return cfg, errors.New("duplicate configuration")
		}
		seen[name] = true
		var value string
		if d.Decode(&value) != nil {
			return cfg, errors.New("configuration values must be strings")
		}
		if name == "iam_origin" && value == "" {
			return cfg, errors.New("present IAM origin must be a nonempty string")
		}
	}
	if _, err = d.Token(); err != nil {
		return cfg, errors.New("invalid configuration")
	}
	if _, err = d.Token(); err != io.EOF {
		return cfg, errors.New("trailing configuration")
	}
	d = json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err = d.Decode(&cfg); err != nil {
		return cfg, errors.New("unknown configuration field")
	}
	for _, v := range []string{cfg.Origin, cfg.STSOrigin, cfg.Account, cfg.Environment, cfg.Listen, cfg.CAFile, cfg.CertificateFile, cfg.KeyFile} {
		if v == "" {
			return cfg, errors.New("explicit configuration fields required")
		}
	}
	host, port, err := net.SplitHostPort(cfg.Listen)
	number, portErr := strconv.Atoi(port)
	origin, originErr := url.Parse(cfg.Origin)
	if err != nil || net.ParseIP(host) == nil || portErr != nil || number < 1 || number > 65535 || originErr != nil {
		return cfg, errors.New("explicit numeric listen address required")
	}
	expectedPort := origin.Port()
	if expectedPort == "" {
		expectedPort = "443"
	}
	if port != expectedPort {
		return cfg, errors.New("listen port must match the configured direct TLS origin")
	}
	return cfg, nil
}

func main() {
	path := flag.String("config", "", "operator-owned configuration file; no credentials")
	flag.Parse()
	if *path == "" || flag.NArg() != 0 {
		log.Fatal("An explicit configuration file is required.")
	}
	file, err := os.Open(*path)
	if err != nil {
		log.Fatal("Configuration unavailable.")
	}
	data, err := io.ReadAll(io.LimitReader(file, (16<<10)+1))
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		log.Fatal("Configuration unavailable.")
	}
	cfg, err := decode(data)
	if err != nil {
		log.Fatal("Configuration rejected.")
	}
	ca, err := os.Open(cfg.CAFile)
	if err != nil {
		log.Fatal("CA trust unavailable.")
	}
	pem, err := io.ReadAll(io.LimitReader(ca, (1<<20)+1))
	closeErr = ca.Close()
	if err != nil || closeErr != nil || len(pem) > 1<<20 {
		log.Fatal("CA trust rejected.")
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		log.Fatal("CA trust rejected.")
	}
	app, err := console.New(console.Config{Origin: cfg.Origin, STSOrigin: cfg.STSOrigin, IAMOrigin: cfg.IAMOrigin, Account: cfg.Account, Environment: cfg.Environment, Roots: roots})
	if err != nil {
		log.Fatal("Console trust configuration rejected.")
	}
	defer app.Close()
	server := app.HTTPServer(cfg.Listen)
	// Suppress net/http's raw TLS peer/error log. Neither request data nor API
	// errors may enter logs; operational logging uses fixed classes only.
	server.ErrorLog = log.New(io.Discard, "", 0)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	finished := make(chan struct{})
	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		select {
		case <-ctx.Done():
			deadline, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if server.Shutdown(deadline) != nil {
				_ = server.Close()
			}
			app.Close()
		case <-finished:
		}
	}()
	log.Print("Starting protected identity candidate; browser/native qualification remains open.")
	err = server.ListenAndServeTLS(cfg.CertificateFile, cfg.KeyFile)
	close(finished)
	<-shutdownDone
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Print("Console stopped with a serving failure.")
		os.Exit(1)
	}
}
