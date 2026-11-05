// SPDX-License-Identifier: BSD-3-Clause
// Package probe runs only against an explicitly supplied loopback developer fixture.
package probe

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go/middleware"
)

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

type Fixture struct {
	bundle Bundle
	ca     []byte
}

type Case struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
}

type Report struct {
	SDK      string `json:"sdk"`
	Endpoint string `json:"endpoint"`
	Cases    []Case `json:"cases"`
	Passed   bool   `json:"passed"`
}

// Load rejects unsafe files and any endpoint that could reach an AWS service.
func Load(path string) (Fixture, error) {
	var empty Fixture
	absolute, err := filepath.Abs(path)
	if err != nil {
		return empty, errors.New("invalid fixture path")
	}
	dir := filepath.Dir(absolute)
	info, err := os.Lstat(dir)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || !owned(info) || info.Mode().Perm() != 0o700 {
		return empty, errors.New("fixture directory must be owner-only and not a symlink")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return empty, errors.New("cannot open fixture directory")
	}
	defer root.Close()
	data, err := readOwned(root, filepath.Base(absolute))
	if err != nil {
		return empty, err
	}
	if err := uniqueJSON(data); err != nil {
		return empty, errors.New("fixture has ambiguous JSON")
	}
	var bundle Bundle
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&bundle); err != nil {
		return empty, errors.New("invalid fixture schema")
	}
	if bundle.SchemaVersion != 1 || bundle.Region != "us-east-1" || len(bundle.Account) != 12 || bundle.AccessKeyID == "" || bundle.SecretAccessKey == "" || bundle.UserID == "" || bundle.ARN != "arn:aws:iam::"+bundle.Account+":user/bootstrap" {
		return empty, errors.New("unsupported fixture configuration")
	}
	for _, char := range bundle.Account {
		if char < '0' || char > '9' {
			return empty, errors.New("invalid fixture account")
		}
	}
	for _, endpoint := range []string{bundle.IAMEndpoint, bundle.STSEndpoint} {
		if !loopbackEndpoint(endpoint) {
			return empty, errors.New("only explicit HTTPS loopback endpoints are allowed")
		}
	}
	if filepath.Dir(bundle.CAFile) != dir {
		return empty, errors.New("CA must be inside the protected fixture directory")
	}
	ca, err := readOwned(root, filepath.Base(bundle.CAFile))
	if err != nil {
		return empty, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return empty, errors.New("invalid fixture CA")
	}
	return Fixture{bundle: bundle, ca: ca}, nil
}

func owned(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && strconv.FormatUint(uint64(stat.Uid), 10) == strconv.Itoa(os.Geteuid())
}

func readOwned(root *os.Root, name string) ([]byte, error) {
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || !owned(info) {
		return nil, errors.New("fixture files must be owner-only regular files")
	}
	file, err := root.Open(name)
	if err != nil {
		return nil, errors.New("cannot open fixture file")
	}
	defer file.Close()
	actual, err := file.Stat()
	if err != nil || !os.SameFile(info, actual) {
		return nil, errors.New("fixture changed while opening")
	}
	data, err := io.ReadAll(io.LimitReader(file, 64<<10+1))
	if err != nil || len(data) > 64<<10 {
		return nil, errors.New("fixture exceeds the size limit")
	}
	return data, nil
}

func uniqueJSON(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	var walk func() error
	walk = func() error {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		if delim, ok := token.(json.Delim); ok {
			switch delim {
			case '{':
				keys := map[string]bool{}
				for decoder.More() {
					key, err := decoder.Token()
					if err != nil {
						return err
					}
					name, ok := key.(string)
					if !ok || keys[name] {
						return errors.New("duplicate key")
					}
					keys[name] = true
					if err := walk(); err != nil {
						return err
					}
				}
			case '[':
				for decoder.More() {
					if err := walk(); err != nil {
						return err
					}
				}
			default:
				return errors.New("unexpected JSON delimiter")
			}
			_, err = decoder.Token()
			return err
		}
		return nil
	}
	if err := walk(); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON")
	}
	return nil
}

func loopbackEndpoint(value string) bool {
	u, err := url.Parse(value)
	if err != nil || u.Scheme != "https" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" || (u.Path != "" && u.Path != "/") || u.Port() == "" {
		return false
	}
	ip := net.ParseIP(u.Hostname())
	return ip != nil && ip.IsLoopback()
}

type guardedTransport struct {
	base            *http.Transport
	hosts           map[string]bool
	diagnostics     bool
	successServices map[string]string
}

func (g guardedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL == nil {
		return nil, errors.New("request left the fixture endpoint")
	}
	endpoint := *r.URL
	endpoint.RawQuery = ""
	endpoint.ForceQuery = false
	if g.diagnostics && endpoint.Path == "/health" && endpoint.RawPath == "" {
		endpoint.Path = ""
	}
	if !loopbackEndpoint(endpoint.String()) || !g.hosts[r.URL.Host] || r.Host != "" && r.Host != r.URL.Host {
		return nil, errors.New("request left the fixture endpoint")
	}
	response, err := g.base.RoundTrip(r)
	action := middleware.GetOperationName(r.Context())
	if err != nil || g.successServices == nil || action == "" || response.StatusCode >= 300 {
		return response, err
	}
	data, readErr := io.ReadAll(io.LimitReader(response.Body, successBodyLimit+1))
	closeErr := response.Body.Close()
	ids := response.Header.Values("X-Amzn-Requestid")
	if readErr != nil || closeErr != nil || len(ids) != 1 ||
		!querySuccessEnvelope(data, g.successServices[r.URL.Host], response.StatusCode, action, ids[0]) {
		return nil, errors.New("M1-QUERY-001: invalid success envelope")
	}
	response.Body = io.NopCloser(bytes.NewReader(data))
	return response, nil
}

// Run uses official clients and never imports Aervium internal implementation.
func Run(ctx context.Context, fixture Fixture) Report {
	b := fixture.bundle
	report := Report{SDK: "root v1.47.1 / STS v1.51.1", Endpoint: b.STSEndpoint, Passed: true}
	add := func(id, name string, passed bool) {
		report.Cases = append(report.Cases, Case{id, name, passed})
		report.Passed = report.Passed && passed
	}
	client, credentials, closeClient := newSuccessClient(fixture)
	defer closeClient()
	sdk := sts.NewFromConfig(aws.Config{Region: b.Region, HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return credentials, nil })}, func(o *sts.Options) { o.BaseEndpoint = aws.String(b.STSEndpoint) })
	identity, err := sdk.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	add("STS-IDENTITY-001", "official-sdk-post", err == nil && callerIdentityFields(identity, b.Account, b.UserID, b.ARN))
	const body = "Action=GetCallerIdentity&Version=2011-06-15"
	tests := []struct {
		name, id, method, endpoint, payload, service, region string
		when                                                 time.Time
		sign                                                 bool
		tamper                                               bool
		status                                               int
		code                                                 string
	}{
		{"signed-get", "M1-QUERY-001", "GET", strings.TrimSuffix(b.STSEndpoint, "/") + "/?" + body, "", "sts", b.Region, time.Now(), true, false, 200, ""},
		{"unsigned", "IAM-SIGV4-002", "POST", b.STSEndpoint, body, "sts", b.Region, time.Now(), false, false, 403, "MissingAuthenticationToken"},
		{"body-tamper", "IAM-SIGV4-002", "POST", b.STSEndpoint, body, "sts", b.Region, time.Now(), true, true, 403, "SignatureDoesNotMatch"},
		{"wrong-service", "IAM-SIGV4-002", "POST", b.STSEndpoint, body, "iam", b.Region, time.Now(), true, false, 403, "SignatureDoesNotMatch"},
		{"wrong-region", "IAM-SIGV4-002", "POST", b.STSEndpoint, body, "sts", "us-west-2", time.Now(), true, false, 403, "SignatureDoesNotMatch"},
		{"expired-request", "IAM-SIGV4-003", "POST", b.STSEndpoint, body, "sts", b.Region, time.Now().Add(-16 * time.Minute), true, false, 400, "RequestExpired"},
		{"duplicate-action", "M1-QUERY-002", "POST", b.STSEndpoint, body + "&Action=AssumeRole", "sts", b.Region, time.Now(), true, false, 400, "ValidationError"},
		{"unsupported-action", "M1-QUERY-002", "POST", b.STSEndpoint, "Action=GetSessionToken&Version=2011-06-15", "sts", b.Region, time.Now(), true, false, 400, "InvalidAction"},
		{"iam-routing", "M1-QUERY-002", "POST", b.IAMEndpoint, "Action=ListGroups&Version=2010-05-08", "iam", b.Region, time.Now(), true, false, 400, "InvalidAction"},
	}
	for _, tc := range tests {
		r, err := http.NewRequestWithContext(ctx, tc.method, tc.endpoint, strings.NewReader(tc.payload))
		if err != nil {
			add(tc.id, tc.name, false)
			continue
		}
		if tc.method == "POST" {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		hash := sha256.Sum256([]byte(tc.payload))
		if tc.sign {
			err = v4.NewSigner().SignHTTP(ctx, credentials, r, hex.EncodeToString(hash[:]), tc.service, tc.region, tc.when)
		}
		if err != nil {
			add(tc.id, tc.name, false)
			continue
		}
		if tc.tamper {
			r.Body = io.NopCloser(strings.NewReader(strings.Replace(tc.payload, "2011-06-15", "2011-06-14", 1)))
		}
		response, err := client.Do(r)
		if err != nil {
			add(tc.id, tc.name, false)
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(response.Body, 64<<10+1))
		closeErr := response.Body.Close()
		var decoded struct {
			XMLName   xml.Name
			Code      string `xml:"Error>Code"`
			ID        string `xml:"RequestId"`
			SuccessID string `xml:"ResponseMetadata>RequestId"`
			Account   string `xml:"GetCallerIdentityResult>Account"`
			ARN       string `xml:"GetCallerIdentityResult>Arn"`
			UserID    string `xml:"GetCallerIdentityResult>UserId"`
		}
		decodeErr := xml.Unmarshal(data, &decoded)
		passed := readErr == nil && closeErr == nil && len(data) <= 64<<10 && len(response.Header.Values("X-Amzn-Requestid")) == 1 && decodeErr == nil && response.StatusCode == tc.status && decoded.Code == tc.code
		if tc.status == 200 {
			passed = passed && querySuccessEnvelope(data, "sts", response.StatusCode, "GetCallerIdentity", response.Header.Get("X-Amzn-Requestid")) && decoded.Account == b.Account && decoded.ARN == b.ARN && decoded.UserID == b.UserID && len(decoded.SuccessID) == 32 && decoded.SuccessID == response.Header.Get("X-Amzn-Requestid") && decoded.XMLName.Space == "https://sts.amazonaws.com/doc/2011-06-15/"
		} else {
			responseService := "sts"
			if tc.endpoint == b.IAMEndpoint {
				responseService = "iam"
			}
			passed = passed && queryErrorEnvelope(data, responseService, response.StatusCode, tc.code, response.Header.Get("X-Amzn-Requestid"))
		}
		add(tc.id, tc.name, passed)
	}
	return report
}

func newSuccessClient(fixture Fixture) (*http.Client, aws.Credentials, func()) {
	client, credentials, closeClient := newClient(fixture)
	guard := client.Transport.(guardedTransport)
	iamURL, _ := url.Parse(fixture.bundle.IAMEndpoint)
	stsURL, _ := url.Parse(fixture.bundle.STSEndpoint)
	guard.successServices = map[string]string{iamURL.Host: "iam", stsURL.Host: "sts"}
	client.Transport = guard
	return client, credentials, closeClient
}

func newClient(fixture Fixture) (*http.Client, aws.Credentials, func()) {
	return newHTTPClient(fixture, false)
}

func newHTTPClient(fixture Fixture, diagnostics bool) (*http.Client, aws.Credentials, func()) {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(fixture.ca)
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool}, DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 5 * time.Second}
	stsURL, _ := url.Parse(fixture.bundle.STSEndpoint)
	iamURL, _ := url.Parse(fixture.bundle.IAMEndpoint)
	client := &http.Client{Transport: guardedTransport{base: transport, hosts: map[string]bool{stsURL.Host: true, iamURL.Host: true}, diagnostics: diagnostics}, Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("redirects are forbidden") }}
	credentials := aws.Credentials{AccessKeyID: fixture.bundle.AccessKeyID, SecretAccessKey: fixture.bundle.SecretAccessKey}

	return client, credentials, transport.CloseIdleConnections
}
