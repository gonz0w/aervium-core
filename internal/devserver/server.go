// SPDX-License-Identifier: BSD-3-Clause
// Package devserver owns the ephemeral loopback TLS identity probe.
package devserver

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gonz0w/bsdcloud-core/internal/identity"
	"github.com/gonz0w/bsdcloud-core/internal/queryapi"
	"github.com/gonz0w/bsdcloud-core/internal/sigv4"
)

type Config struct {
	Account   string
	IAMListen string
	STSListen string
	Audit     io.Writer
}

type synchronizedWriter struct {
	mu     sync.Mutex
	writer io.Writer
	state  atomic.Int32 // 0: unproven, 1: last write accepted, 2: last write failed
}

func (w *synchronizedWriter) Write(data []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	accepted := false
	defer func() {
		if accepted {
			w.state.Store(1)
		} else {
			w.state.Store(2)
		}
	}()
	n, err := w.writer.Write(data)
	accepted = err == nil && n == len(data)
	return n, err
}

// Info may be printed to identify endpoints and the protected bundle location.
type Info struct {
	Account     string `json:"account"`
	Region      string `json:"region"`
	IAMEndpoint string `json:"iam_endpoint"`
	STSEndpoint string `json:"sts_endpoint"`
	BundlePath  string `json:"bundle_path"`
}

// Bundle is the documented operator fixture schema, containing live secrets.
// It is written only into an owner-only, per-process temporary directory.
type Bundle struct {
	SchemaVersion   int    `json:"schema_version"`
	Account         string `json:"account"`
	Region          string `json:"region"`
	IAMEndpoint     string `json:"iam_endpoint"`
	STSEndpoint     string `json:"sts_endpoint"`
	CAFile          string `json:"ca_file"`
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	UserID          string `json:"user_id"`
	ARN             string `json:"arn"`
}

type Server struct {
	Info     Info
	Errors   <-chan error
	servers  []*http.Server
	dir      string
	once     sync.Once
	closeErr error
	ready    atomic.Bool
}

var accountPattern = regexp.MustCompile(`^[0-9]{12}$`)

func Start(config Config) (*Server, error) {
	if !accountPattern.MatchString(config.Account) || config.Audit == nil {
		return nil, errors.New("a 12-digit account and audit sink are required")
	}
	for _, address := range []string{config.IAMListen, config.STSListen} {
		if err := validateListen(address); err != nil {
			return nil, err
		}
	}
	dir, err := os.MkdirTemp("", "bsdcloud-dev-")
	if err != nil {
		return nil, errors.New("cannot create the protected developer directory")
	}
	s := &Server{dir: dir}
	success := false
	var listeners []net.Listener
	defer func() {
		if !success {
			for _, listener := range listeners {
				_ = listener.Close()
			}
			_ = os.RemoveAll(dir)
		}
	}()
	certificate, ca, err := makeCertificate()
	if err != nil {
		return nil, errors.New("cannot create developer TLS material")
	}
	keyID, err := randomName("AKIA", 10, 16)
	if err != nil {
		return nil, errors.New("cannot generate bootstrap credentials")
	}
	userID, err := randomName("AIDA", 11, 17)
	if err != nil {
		return nil, errors.New("cannot generate bootstrap identity")
	}
	var secret [30]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return nil, errors.New("cannot generate bootstrap credentials")
	}
	bundle := Bundle{SchemaVersion: 1, Account: config.Account, Region: "us-east-1",
		CAFile: filepath.Join(dir, "ca.pem"), AccessKeyID: keyID,
		SecretAccessKey: base64.StdEncoding.EncodeToString(secret[:]), UserID: userID,
		ARN: "arn:aws:iam::" + config.Account + ":user/bootstrap"}
	state, err := identity.New(identity.Config{Account: bundle.Account, Clock: time.Now, Random: rand.Reader, BootstrapUserID: bundle.UserID, BootstrapKeyID: bundle.AccessKeyID, BootstrapSecret: bundle.SecretAccessKey})
	if err != nil {
		return nil, errors.New("cannot create the developer identity state")
	}
	errorChannel := make(chan error, 2)
	s.Errors = errorChannel
	sharedAudit := &synchronizedWriter{writer: config.Audit}
	for i, address := range []string{config.IAMListen, config.STSListen} {
		listener, err := net.Listen("tcp", address)
		if err != nil {
			return nil, errors.New("cannot bind a developer listener")
		}
		listeners = append(listeners, listener)
		service := "iam"
		endpoint := "https://" + listener.Addr().String()
		if i == 0 {
			bundle.IAMEndpoint = endpoint
		} else {
			service = "sts"
			bundle.STSEndpoint = endpoint
		}
		handler, err := queryapi.New(queryapi.Config{Audit: sharedAudit, Identity: state, Verifier: sigv4.Verifier{
			Service: service, Region: bundle.Region, Host: listener.Addr().String(), Account: bundle.Account, Clock: time.Now,
			Lookup: state.Lookup,
		}})
		if err != nil {
			return nil, err
		}
		health := &healthHandler{query: handler, state: state, audit: sharedAudit, ready: &s.ready,
			account: bundle.Account, region: bundle.Region, service: service, host: listener.Addr().String()}
		server := &http.Server{Handler: health, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
			WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: queryapi.MaxHeaderBytes,
			TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{certificate}},
			// Protocol/parser errors must not print raw requests or recovered values.
			ErrorLog: log.New(io.Discard, "", 0),
		}
		s.servers = append(s.servers, server)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, errors.New("cannot open the protected developer directory")
	}
	defer root.Close()
	if err := writeExclusive(root, "ca.pem", ca); err != nil {
		return nil, errors.New("cannot write the protected test CA")
	}
	bundlePath := filepath.Join(dir, "credentials.json")
	data, err := json.Marshal(bundle)
	if err != nil {
		return nil, errors.New("cannot encode the credential bundle")
	}
	if err := writeExclusive(root, "credentials.json", append(data, '\n')); err != nil {
		return nil, errors.New("cannot write the protected credential bundle")
	}
	s.Info = Info{Account: bundle.Account, Region: bundle.Region, IAMEndpoint: bundle.IAMEndpoint,
		STSEndpoint: bundle.STSEndpoint, BundlePath: bundlePath}
	s.ready.Store(true)
	for i, server := range s.servers {
		listener := listeners[i]
		go func() {
			if err := server.ServeTLS(listener, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
				s.ready.Store(false)
				errorChannel <- errors.New("a developer listener failed")
			}
		}()
	}
	success = true
	return s, nil
}

// Close stops both listeners and removes this process's temporary bundle.
func (s *Server) Close(ctx context.Context) error {
	s.once.Do(func() {
		s.ready.Store(false)
		var failures []error
		for _, server := range s.servers {
			if err := server.Shutdown(ctx); err != nil {
				failures = append(failures, errors.New("developer shutdown deadline was exceeded"))
				_ = server.Close()
			}
		}
		if err := os.RemoveAll(s.dir); err != nil {
			failures = append(failures, errors.New("developer bundle cleanup failed"))
		}
		s.closeErr = errors.Join(failures...)
	})
	return s.closeErr
}

func validateListen(address string) error {
	host, port, err := net.SplitHostPort(address)
	if err != nil || port == "" || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		return errors.New("listener addresses must use a literal loopback IP and port")
	}
	return nil
}

func writeExclusive(root *os.Root, name string, data []byte) error {
	file, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	n, writeErr := file.Write(data)
	closeErr := file.Close()
	if writeErr != nil {
		return writeErr
	}
	if n != len(data) {
		return io.ErrShortWrite
	}
	return closeErr
}

func randomName(prefix string, bytes, chars int) (string, error) {
	data := make([]byte, bytes)
	if _, err := rand.Read(data); err != nil {
		return "", err
	}
	return prefix + base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(data)[:chars], nil
}

func makeCertificate() (tls.Certificate, []byte, error) {
	var empty tls.Certificate
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return empty, nil, err
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return empty, nil, err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	caSerial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return empty, nil, err
	}
	leafSerial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return empty, nil, err
	}
	now := time.Now().UTC()
	ca := &x509.Certificate{SerialNumber: caSerial, Subject: pkix.Name{CommonName: "BSD Cloud developer CA"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return empty, nil, err
	}
	// CreateCertificate derives the CA's subject key identifier in the encoded
	// certificate. Use that issued certificate as parent so the leaf inherits
	// the matching authority key identifier required by strict X.509 clients.
	issuer, err := x509.ParseCertificate(caDER)
	if err != nil {
		return empty, nil, fmt.Errorf("parse generated CA certificate: %w", err)
	}
	leaf := &x509.Certificate{SerialNumber: leafSerial, Subject: pkix.Name{CommonName: "BSD Cloud loopback probe"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour), BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, issuer, &leafKey.PublicKey, caKey)
	if err != nil {
		return empty, nil, err
	}
	parsed, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return empty, nil, fmt.Errorf("parse generated certificate: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{leafDER, caDER}, PrivateKey: leafKey, Leaf: parsed},
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), nil
}
