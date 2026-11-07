// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const stsNamespace = "https://sts.amazonaws.com/doc/2011-06-15/"
const identityBody = "Action=GetCallerIdentity&Version=2011-06-15"

var errIdentity = errors.New("identity verification failed")
var accountPattern = regexp.MustCompile(`^[0-9]{12}$`)
var requestIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{32}$`)
var roleIdentityPattern = regexp.MustCompile(`^arn:aws:sts::([0-9]{12}):assumed-role/([A-Za-z0-9_+=,.@-]{1,64})/([A-Za-z0-9_+=,.@-]{2,64})$`)
var userIDPattern = regexp.MustCompile(`^[A-Za-z0-9]{1,128}:[A-Za-z0-9_+=,.@-]{2,64}$`)

// Credentials are supplied by a user, never loaded from an ambient provider.
// This type must not be logged, marshaled or placed in a browser projection.
type Credentials struct{ AccessKey, Secret, Token string }

func (c Credentials) valid() bool {
	for _, s := range []string{c.AccessKey, c.Secret, c.Token} {
		if len(s) == 0 || len(s) > 8192 {
			return false
		}
		for _, b := range []byte(s) {
			if b < 33 || b > 126 {
				return false
			}
		}
	}
	if len(c.AccessKey) > 128 || strings.ContainsAny(c.AccessKey, "/,=") {
		return false
	}
	return true
}

// Identity is a validated display projection, never an authorization decision.
type Identity struct{ Account, UserID, ARN string }

type identityClient struct {
	origin  string
	account string
	client  *http.Client
}

func httpsOrigin(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" ||
		u.Host != strings.ToLower(u.Host) || strings.HasSuffix(u.Hostname(), ".") || strings.ContainsAny(u.Host, "\\%\r\n\t ") {
		return nil, errors.New("an explicit HTTPS origin without path or credentials is required")
	}
	if u.String() != raw || strings.ContainsAny(raw, "?#") {
		return nil, errors.New("canonical HTTPS origin required")
	}
	for _, b := range []byte(u.Host) {
		if b < 33 || b > 126 {
			return nil, errors.New("ASCII HTTPS host required")
		}
	}
	if strings.HasSuffix(u.Host, ":") {
		return nil, errors.New("empty HTTPS port")
	}
	if u.Port() == "0" {
		return nil, errors.New("invalid HTTPS port")
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return nil, errors.New("invalid HTTPS port")
		}
	}
	return u, nil
}

func newIdentityClient(origin, account string, roots *x509.CertPool) (*identityClient, error) {
	if _, err := httpsOrigin(origin); err != nil {
		return nil, err
	}
	if roots == nil || !accountPattern.MatchString(account) {
		return nil, errors.New("explicit CA trust and account required")
	}
	transport := &http.Transport{
		Proxy:                  nil,
		DialContext:            (&net.Dialer{Timeout: 3 * time.Second}).DialContext,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots.Clone()},
		TLSHandshakeTimeout:    3 * time.Second,
		ResponseHeaderTimeout:  5 * time.Second,
		MaxResponseHeaderBytes: 16 << 10,
		DisableCompression:     true,
		// Disable connection reuse to prohibit the transport's automatic retry
		// of an idempotent request on a previously used failed connection.
		DisableKeepAlives: true,
		ForceAttemptHTTP2: false,
		TLSNextProto:      map[string]func(string, *tls.Conn) http.RoundTripper{},
	}
	return &identityClient{origin: origin, account: account, client: &http.Client{
		Transport: transport, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (c *identityClient) read(ctx context.Context, credentials Credentials, now time.Time) (Identity, error) {
	var empty Identity
	if !credentials.valid() {
		return empty, errIdentity
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, c.origin+"/", strings.NewReader(identityBody))
	if err != nil {
		return empty, errIdentity
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Accept-Encoding", "identity")
	sign(r, credentials, now)
	response, err := c.client.Do(r)
	if err != nil {
		return empty, errIdentity
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.Header.Get("Content-Encoding") != "" || len(response.Header.Values("Content-Encoding")) > 1 {
		return empty, errIdentity
	}
	if len(response.Header.Values("Content-Type")) != 1 || len(response.Header.Values("X-Amzn-Requestid")) != 1 {
		return empty, errIdentity
	}
	media, params, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || (media != "text/xml" && media != "application/xml") || (len(params) != 0 && (len(params) != 1 || !strings.EqualFold(params["charset"], "utf-8"))) {
		return empty, errIdentity
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, (1<<20)+1))
	if err != nil || len(body) > 1<<20 {
		return empty, errIdentity
	}
	return parseIdentity(body, response.Header.Get("X-Amzn-Requestid"), c.account)
}

func digest(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }
func mac(key []byte, value string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(value))
	return h.Sum(nil)
}

// sign supports only the fixed root STS POST. It is not a generic AWS signer.
func sign(r *http.Request, c Credentials, now time.Time) {
	signQuery(r, c, now, identityBody, "sts")
}

// Only fixed STS identity and admitted IAM read clients call this private signer.
// Neither browser input nor an upstream response selects service or endpoint.
func signQuery(r *http.Request, c Credentials, now time.Time, body, service string) {
	stamp := now.UTC().Format("20060102T150405Z")
	date := stamp[:8]
	r.Header.Set("X-Amz-Date", stamp)
	r.Header.Set("X-Amz-Security-Token", c.Token)
	r.Header.Set("X-Amz-Content-Sha256", digest([]byte(body)))
	names := "content-type;host;x-amz-content-sha256;x-amz-date;x-amz-security-token"
	headers := "content-type:application/x-www-form-urlencoded\nhost:" + r.URL.Host + "\nx-amz-content-sha256:" + digest([]byte(body)) + "\nx-amz-date:" + stamp + "\nx-amz-security-token:" + c.Token + "\n"
	canonical := "POST\n/\n\n" + headers + "\n" + names + "\n" + digest([]byte(body))
	scope := date + "/us-east-1/" + service + "/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + stamp + "\n" + scope + "\n" + digest([]byte(canonical))
	key := mac([]byte("AWS4"+c.Secret), date)
	key = mac(key, "us-east-1")
	key = mac(key, service)
	key = mac(key, "aws4_request")
	r.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+c.AccessKey+"/"+scope+", SignedHeaders="+names+", Signature="+hex.EncodeToString(mac(key, toSign)))
}

type xmlNode struct {
	name     string
	text     strings.Builder
	children map[string]*xmlNode
	members  []*xmlNode
}

func parseIdentity(body []byte, requestID, account string) (Identity, error) {
	var empty Identity
	if len(body) > 1<<20 || !requestIDPattern.MatchString(requestID) {
		return empty, errIdentity
	}
	root, err := parseQueryXML(body, stsNamespace)
	if err != nil {
		return empty, errIdentity
	}
	if root.name != "GetCallerIdentityResponse" || !shape(root, "GetCallerIdentityResult", "ResponseMetadata") {
		return empty, errIdentity
	}
	result := root.children["GetCallerIdentityResult"]
	metadata := root.children["ResponseMetadata"]
	if !shape(result, "UserId", "Account", "Arn") || !shape(metadata, "RequestId") {
		return empty, errIdentity
	}
	values := map[string]string{}
	for _, p := range []*xmlNode{result, metadata} {
		for name, n := range p.children {
			if len(n.children) != 0 || n.text.Len() == 0 || n.text.Len() > 2048 || strings.TrimSpace(n.text.String()) != n.text.String() {
				return empty, errIdentity
			}
			values[name] = n.text.String()
		}
	}
	parts := roleIdentityPattern.FindStringSubmatch(values["Arn"])
	if values["Account"] != account || !accountPattern.MatchString(account) || values["RequestId"] != requestID ||
		len(parts) != 4 || parts[1] != account || !userIDPattern.MatchString(values["UserId"]) || !strings.HasSuffix(values["UserId"], ":"+parts[3]) {
		return empty, errIdentity
	}
	return Identity{Account: account, UserID: values["UserId"], ARN: values["Arn"]}, nil
}

func shape(n *xmlNode, names ...string) bool {
	if n == nil || len(n.members) != 0 || strings.TrimSpace(n.text.String()) != "" || len(n.children) != len(names) {
		return false
	}
	for _, name := range names {
		if n.children[name] == nil {
			return false
		}
	}
	return true
}

// Shared strict bounded Query tree reader; operation-specific projections below
// remain exact and reject unknown fields. Existing reads permit no repeated members.
func parseQueryXML(body []byte, namespace string) (*xmlNode, error) {
	return readQueryXML(body, namespace, "", "")
}

// Only a fixed list response/result/container profile permits repeated members.
func readQueryXML(body []byte, namespace, action, container string) (*xmlNode, error) {
	if len(body) > 1<<20 {
		return nil, errIdentity
	}
	decoder := xml.NewDecoder(bytes.NewReader(body))
	var stack []*xmlNode
	var root *xmlNode
	tokens := 0
	declaration := false
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errIdentity
		}
		tokens++
		if tokens > 10000 {
			return nil, errIdentity
		}
		switch t := token.(type) {
		case xml.StartElement:
			if len(stack) >= 16 || t.Name.Space != namespace {
				return nil, errIdentity
			}
			attributes := make(map[xml.Name]bool, len(t.Attr))
			for _, a := range t.Attr {
				if attributes[a.Name] || !(a.Name.Space == "xmlns" || a.Name.Space == "" && a.Name.Local == "xmlns") || a.Value != namespace {
					return nil, errIdentity
				}
				attributes[a.Name] = true
			}
			n := &xmlNode{name: t.Name.Local, children: map[string]*xmlNode{}}
			if len(stack) == 0 {
				if root != nil {
					return nil, errIdentity
				}
				root = n
			} else {
				parent := stack[len(stack)-1]
				if container != "" && len(stack) == 3 && stack[0].name == action+"Response" && stack[1].name == action+"Result" && parent.name == container {
					if n.name != "member" || len(parent.members) >= 50 {
						return nil, errIdentity
					}
					parent.members = append(parent.members, n)
				} else {
					if parent.children[n.name] != nil {
						return nil, errIdentity
					}
					parent.children[n.name] = n
				}
			}
			stack = append(stack, n)
		case xml.EndElement:
			if len(stack) == 0 {
				return nil, errIdentity
			}
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(stack) == 0 {
				if strings.TrimSpace(string(t)) != "" {
					return nil, errIdentity
				}
			} else {
				stack[len(stack)-1].text.Write(t)
			}
		case xml.Comment:
		case xml.ProcInst:
			// Core writes exactly this optional declaration. No later PI or DTD.
			if declaration || root != nil || t.Target != "xml" || !bytes.HasPrefix(body, []byte("<?xml ")) || string(t.Inst) != `version="1.0" encoding="UTF-8"` {
				return nil, errIdentity
			}
			declaration = true
		default:
			return nil, errIdentity
		}
	}
	if root == nil || len(stack) != 0 {
		return nil, errIdentity
	}
	return root, nil
}
