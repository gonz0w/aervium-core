// SPDX-License-Identifier: BSD-3-Clause
package console

import (
	"context"
	"crypto/x509"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const iamNamespace = "https://iam.amazonaws.com/doc/2010-05-08/"

var lookupNamePattern = regexp.MustCompile(`^[A-Za-z0-9_+=,.@-]{1,128}$`)
var returnedUserNamePattern = regexp.MustCompile(`^[A-Za-z0-9_+=,.@-]{1,64}$`)
var iamUserIDPattern = regexp.MustCompile(`^[A-Za-z0-9_]{16,128}$`)
var errIAMUnavailable = errors.New("IAM data unavailable")
var errIAMDenied = errors.New("IAM access denied")
var errIAMMissing = errors.New("IAM entity not found")
var errIAMAuthentication = errors.New("IAM authentication rejected")
var errIAMAccount = errors.New("IAM account binding rejected")

// User is the exact admitted GetUser display projection, not a permission cache.
type User struct {
	Name, ID, ARN, Path, Created string
}

type iamClient struct {
	origin, account string
	client          *http.Client
}

func newIAMClient(origin, account string, roots *x509.CertPool) (*iamClient, error) {
	// Reuse the explicit TLS/CA/name, no-proxy/no-redirect/no-retry transport.
	transport, err := newIdentityClient(origin, account, roots)
	if err != nil {
		return nil, err
	}
	return &iamClient{origin: origin, account: account, client: transport.client}, nil
}

func (c *iamClient) read(ctx context.Context, credentials Credentials, name string, now time.Time) (User, error) {
	var empty User
	if !credentials.valid() || !lookupNamePattern.MatchString(name) {
		return empty, errIAMUnavailable
	}
	body, requestID, status, err := c.query(ctx, credentials, "GetUser", url.Values{"UserName": {name}}, now)
	if err != nil {
		return empty, err
	}
	return parseUser(body, requestID, c.account, name, status)
}

// query is private transport shared only by the four fixed typed reads. No
// browser or upstream value can select an operation, service, origin or scope.
func (c *iamClient) query(ctx context.Context, credentials Credentials, action string, fields url.Values, now time.Time) ([]byte, string, int, error) {
	fields.Set("Action", action)
	fields.Set("Version", "2010-05-08")
	body := fields.Encode()
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, c.origin+"/", strings.NewReader(body))
	if err != nil {
		return nil, "", 0, errIAMUnavailable
	}
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Accept-Encoding", "identity")
	signQuery(r, credentials, now, body, "iam")
	response, err := c.client.Do(r)
	if err != nil {
		return nil, "", 0, errIAMUnavailable
	}
	defer response.Body.Close()
	if response.Header.Get("Content-Encoding") != "" || len(response.Header.Values("Content-Encoding")) > 1 ||
		len(response.Header.Values("Content-Type")) != 1 || len(response.Header.Values("X-Amzn-Requestid")) != 1 {
		return nil, "", 0, errIAMUnavailable
	}
	media, params, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || (media != "text/xml" && media != "application/xml") ||
		(len(params) != 0 && (len(params) != 1 || !strings.EqualFold(params["charset"], "utf-8"))) {
		return nil, "", 0, errIAMUnavailable
	}
	cap := int64(1 << 20)
	if response.StatusCode != http.StatusOK {
		cap = 64 << 10
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, cap+1))
	if err != nil || int64(len(data)) > cap {
		return nil, "", 0, errIAMUnavailable
	}
	return data, response.Header.Get("X-Amzn-Requestid"), response.StatusCode, nil
}

func queryLeaf(n *xmlNode, max int) (string, bool) {
	if n == nil || len(n.children) != 0 || len(n.members) != 0 || n.text.Len() == 0 || n.text.Len() > max {
		return "", false
	}
	value := n.text.String()
	return value, strings.TrimSpace(value) == value
}

func parseUser(body []byte, requestID, account, requested string, status int) (User, error) {
	var empty User
	if !requestIDPattern.MatchString(requestID) || !accountPattern.MatchString(account) || !lookupNamePattern.MatchString(requested) {
		return empty, errIAMUnavailable
	}
	root, err := parseQueryXML(body, iamNamespace)
	if err != nil {
		return empty, errIAMUnavailable
	}
	if status != http.StatusOK {
		return empty, parseIAMError(root, body, requestID, status)
	}
	if root.name != "GetUserResponse" || !shape(root, "GetUserResult", "ResponseMetadata") ||
		!shape(root.children["GetUserResult"], "User") || !shape(root.children["ResponseMetadata"], "RequestId") {
		return empty, errIAMUnavailable
	}
	id, ok := queryLeaf(root.children["ResponseMetadata"].children["RequestId"], 32)
	u := root.children["GetUserResult"].children["User"]
	if !ok || id != requestID {
		return empty, errIAMUnavailable
	}
	name, valid := queryLeaf(u.children["UserName"], 64)
	if !valid || !returnedUserNamePattern.MatchString(name) || !strings.EqualFold(requested, name) {
		return empty, errIAMUnavailable
	}
	return projectUser(u, account)
}

func projectUser(u *xmlNode, account string) (User, error) {
	var empty User
	if !shape(u, "Path", "UserName", "UserId", "Arn", "CreateDate") {
		return empty, errIAMUnavailable
	}
	values := map[string]string{}
	for _, field := range []string{"Path", "UserName", "UserId", "Arn", "CreateDate"} {
		value, valid := queryLeaf(u.children[field], 2048)
		if !valid {
			return empty, errIAMUnavailable
		}
		values[field] = value
	}
	if !returnedUserNamePattern.MatchString(values["UserName"]) ||
		!iamUserIDPattern.MatchString(values["UserId"]) || !userPath(values["Path"]) {
		return empty, errIAMUnavailable
	}
	arn := values["Arn"]
	expected := "arn:aws:iam::" + account + ":user" + values["Path"] + values["UserName"]
	if len(arn) < 20 || len(arn) > 2048 || arn != expected {
		parts := strings.SplitN(arn, ":", 6)
		if len(parts) == 6 && parts[0] == "arn" && parts[1] == "aws" && parts[2] == "iam" && parts[3] == "" &&
			accountPattern.MatchString(parts[4]) && parts[4] != account && parts[5] == "user"+values["Path"]+values["UserName"] {
			return empty, errIAMAccount
		}
		return empty, errIAMUnavailable
	}
	created, err := time.Parse(time.RFC3339Nano, values["CreateDate"])
	if err != nil || created.IsZero() || !strings.HasSuffix(values["CreateDate"], "Z") {
		return empty, errIAMUnavailable
	}
	return User{Name: values["UserName"], ID: values["UserId"], ARN: arn, Path: values["Path"], Created: values["CreateDate"]}, nil
}

func userPath(value string) bool {
	if len(value) == 0 || len(value) > 512 || value[0] != '/' || value[len(value)-1] != '/' {
		return false
	}
	for _, b := range []byte(value) {
		if b < 0x21 || b > 0x7e {
			return false
		}
	}
	return true
}

func parseIAMError(root *xmlNode, body []byte, requestID string, status int) error {
	if len(body) > 64<<10 || status < 400 || status > 599 || root.name != "ErrorResponse" || !shape(root, "Error", "RequestId") || !shape(root.children["Error"], "Type", "Code", "Message") {
		return errIAMUnavailable
	}
	e := root.children["Error"]
	kind, ok1 := queryLeaf(e.children["Type"], 16)
	code, ok2 := queryLeaf(e.children["Code"], 128)
	_, ok3 := queryLeaf(e.children["Message"], 1024)
	id, ok4 := queryLeaf(root.children["RequestId"], 32)
	expected := "Sender"
	if status >= 500 {
		expected = "Receiver"
	}
	if !ok1 || !ok2 || !ok3 || !ok4 || id != requestID || kind != expected {
		return errIAMUnavailable
	}
	switch {
	case status == 403 && code == "AccessDenied":
		return errIAMDenied
	case status == 404 && code == "NoSuchEntity":
		return errIAMMissing
	case status == 403 && (code == "UnrecognizedClientException" || code == "ExpiredTokenException"):
		return errIAMAuthentication
	default:
		return errIAMUnavailable
	}
}
