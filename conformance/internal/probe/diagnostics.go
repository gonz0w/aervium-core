// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// These types describe the documented operator contract without Core imports.
type diagnosticObjects struct {
	Users            int `json:"users"`
	Roles            int `json:"roles"`
	Keys             int `json:"access_keys"`
	LiveSessions     int `json:"live_sessions"`
	RetainedSessions int `json:"retained_sessions"`
}
type diagnosticCounters struct {
	Requests     uint64            `json:"requests_total"`
	Succeeded    uint64            `json:"succeeded_total"`
	Rejected     uint64            `json:"rejected_total"`
	QuotaDenials uint64            `json:"quota_denials_total"`
	Actions      map[string]uint64 `json:"actions"`
	Rejections   map[string]uint64 `json:"rejections"`
	Latency      struct {
		Count   uint64 `json:"count"`
		Total   uint64 `json:"total"`
		Max     uint64 `json:"max"`
		Buckets []struct {
			UpperBound int64  `json:"upper_bound_us"`
			Count      uint64 `json:"count"`
		} `json:"buckets"`
	} `json:"latency_us"`
}
type diagnosticHealth struct {
	SchemaVersion int                `json:"schema_version"`
	Account       string             `json:"account"`
	Region        string             `json:"region"`
	Service       string             `json:"service"`
	Ready         bool               `json:"ready"`
	Audit         string             `json:"audit"`
	Objects       diagnosticObjects  `json:"objects"`
	Counters      diagnosticCounters `json:"counters"`
}

func validDiagnostics(h diagnosticHealth, b Bundle, service string) bool {
	o, c := h.Objects, h.Counters
	if h.SchemaVersion != 1 || h.Account != b.Account || h.Region != b.Region || h.Service != service || !h.Ready || h.Audit != "accepted" || o.Users < 1 || o.Users > 100 || o.Roles < 0 || o.Roles > 100 || o.Keys < 1 || o.Keys > 2*o.Users || o.LiveSessions < 0 || o.LiveSessions > o.RetainedSessions || o.RetainedSessions > 1000 {
		return false
	}
	actions := []string{"GetCallerIdentity", "AssumeRole"}
	if service == "iam" {
		actions = []string{"CreateUser", "GetUser", "ListUsers", "DeleteUser", "CreateAccessKey", "ListAccessKeys", "UpdateAccessKey", "DeleteAccessKey", "PutUserPolicy", "GetUserPolicy", "ListUserPolicies", "DeleteUserPolicy", "CreateRole", "GetRole", "ListRoles", "DeleteRole", "UpdateAssumeRolePolicy", "PutRolePolicy", "GetRolePolicy", "ListRolePolicies", "DeleteRolePolicy"}
	}
	actions = append(actions, "unknown", "unsupported")
	if len(c.Actions) != len(actions) || len(c.Rejections) != 9 || c.Succeeded+c.Rejected != c.Requests || c.Latency.Count != c.Requests || c.Latency.Total < c.Latency.Max {
		return false
	}
	var total uint64
	for _, key := range actions {
		count, ok := c.Actions[key]
		if !ok {
			return false
		}
		total += count
	}
	if total != c.Requests {
		return false
	}
	total = 0
	for _, key := range []string{"authentication", "authorization", "validation", "unsupported", "conflict", "quota", "cancellation", "capacity", "internal"} {
		count, ok := c.Rejections[key]
		if !ok {
			return false
		}
		total += count
	}
	if total != c.Rejected || c.Rejections["quota"] != c.QuotaDenials {
		return false
	}
	limits := []int64{1000, 5000, 10000, 50000, 100000, 1000000, -1}
	if len(c.Latency.Buckets) != len(limits) {
		return false
	}
	total = 0
	for i, bucket := range c.Latency.Buckets {
		if bucket.UpperBound != limits[i] {
			return false
		}
		total += bucket.Count
	}
	return total == c.Requests
}

func fetchDiagnostics(ctx context.Context, client *http.Client, b Bundle, service string) (diagnosticHealth, []byte, bool) {
	endpoint := b.STSEndpoint
	if service == "iam" {
		endpoint = b.IAMEndpoint
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(endpoint, "/")+"/health", nil)
	if err != nil {
		return diagnosticHealth{}, nil, false
	}
	response, err := client.Do(request)
	if err != nil {
		return diagnosticHealth{}, nil, false
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, 32<<10+1))
	if err != nil || len(data) > 32<<10 || response.StatusCode != 200 || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Content-Type") != "application/json" || uniqueJSON(data) != nil {
		return diagnosticHealth{}, nil, false
	}
	var health diagnosticHealth
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	decoded := decoder.Decode(&health) == nil
	return health, data, decoded && validDiagnostics(health, b, service)
}

// RunDiagnostics is explicitly an operator test. Compatibility probes keep their
// root-only transport. This suite needs a clean ephemeral bootstrap fixture.
func RunDiagnostics(ctx context.Context, fixture Fixture) (report Report) {
	b := fixture.bundle
	report = Report{SDK: "root v1.47.1 / IAM v1.64.1 / STS v1.51.1", Endpoint: b.STSEndpoint, Passed: true}
	add := func(name string, ok bool) {
		report.Cases = append(report.Cases, Case{"M1-AUDIT-001", name, ok})
		report.Passed = report.Passed && ok
	}
	client, credentials, closeClient := newHTTPClient(fixture, true)
	defer closeClient()
	beforeIAM, _, okIAM := fetchDiagnostics(ctx, client, b, "iam")
	beforeSTS, _, okSTS := fetchDiagnostics(ctx, client, b, "sts")
	baseline := diagnosticObjects{Users: 1, Keys: 1}
	add("operator-iam-health-schema", okIAM && beforeIAM.Objects == baseline)
	add("operator-sts-health-schema", okSTS && beforeSTS.Objects == baseline)
	if !report.Passed {
		return
	}
	polled, _, ok := fetchDiagnostics(ctx, client, b, "sts")
	add("operator-health-polls-not-query-requests", ok && polled.Counters.Requests == beforeSTS.Counters.Requests)
	data, status, id, ok := signedQuery(ctx, client, credentials, b.STSEndpoint, b.Region, "sts", "POST", url.Values{"Action": {"GetCallerIdentity"}, "Version": {"2011-06-15"}})
	var responseID struct {
		ID string `xml:"ResponseMetadata>RequestId"`
	}
	add("operator-signed-request-correlation", ok && status == 200 && xml.Unmarshal(data, &responseID) == nil && len(id) == 32 && id == responseID.ID)
	request, _ := http.NewRequestWithContext(ctx, http.MethodGet, b.STSEndpoint, nil)
	request.Header.Set("X-Amz-Security-Token", "synthetic-private-token-canary")
	response, err := client.Do(request)
	rejected := err == nil && response.StatusCode == 403
	if response != nil {
		rejected = response.Body.Close() == nil && rejected
	}
	add("operator-authentication-rejection", rejected)
	config := aws.Config{Region: b.Region, HTTPClient: client, RetryMaxAttempts: 1, Credentials: aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) { return credentials, nil })}
	admin := iam.NewFromConfig(config, func(o *iam.Options) { o.BaseEndpoint = aws.String(b.IAMEndpoint) })
	stsClient := sts.NewFromConfig(config, func(o *sts.Options) { o.BaseEndpoint = aws.String(b.STSEndpoint) })
	var salt [6]byte
	if _, err = rand.Read(salt[:]); err != nil {
		add("operator-fixture-randomness", false)
		return
	}
	name := "diagnostic-" + hex.EncodeToString(salt[:])
	var keyID *string
	roleCreated := false
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cleaned := true
		if roleCreated {
			_, e := admin.DeleteRole(clean, &iam.DeleteRoleInput{RoleName: aws.String(name)})
			cleaned = e == nil
		}
		if keyID != nil {
			_, e := admin.DeleteAccessKey(clean, &iam.DeleteAccessKeyInput{UserName: aws.String("bootstrap"), AccessKeyId: keyID})
			cleaned = cleaned && e == nil
		}
		final, _, good := fetchDiagnostics(clean, client, b, "iam")
		add("operator-public-cleanup-restores-counts", cleaned && good && final.Objects == baseline)
	}()
	key, err := admin.CreateAccessKey(ctx, &iam.CreateAccessKeyInput{UserName: aws.String("bootstrap")})
	add("operator-create-key", err == nil && key != nil && key.AccessKey != nil)
	if err != nil || key == nil || key.AccessKey == nil {
		return
	}
	keyID = key.AccessKey.AccessKeyId
	_, err = admin.CreateAccessKey(ctx, &iam.CreateAccessKeyInput{UserName: aws.String("bootstrap")})
	add("operator-quota-denial", errorCode(err, "LimitExceeded"))
	created, err := admin.CreateRole(ctx, &iam.CreateRoleInput{RoleName: aws.String(name), AssumeRolePolicyDocument: aws.String(trustPolicy(b.ARN))})
	add("operator-create-role", err == nil && created != nil && created.Role != nil)
	if err != nil || created == nil || created.Role == nil {
		return
	}
	roleCreated = true
	session, err := stsClient.AssumeRole(ctx, &sts.AssumeRoleInput{RoleArn: created.Role.Arn, RoleSessionName: aws.String("synthetic-private-session-canary")})
	add("operator-issue-session", err == nil && session != nil && session.Credentials != nil)
	if err != nil || session == nil || session.Credentials == nil {
		return
	}
	secrets := []string{b.AccessKeyID, b.SecretAccessKey, b.UserID, b.ARN, name, aws.ToString(created.Role.RoleId), aws.ToString(created.Role.Arn), aws.ToString(key.AccessKey.AccessKeyId), aws.ToString(key.AccessKey.SecretAccessKey), aws.ToString(session.Credentials.AccessKeyId), aws.ToString(session.Credentials.SecretAccessKey), aws.ToString(session.Credentials.SessionToken), "synthetic-private-session-canary"}
	// Exercise the name-bearing session principal as well as issuing credentials.
	sessionConfig := config
	sessionConfig.Credentials = aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
		return aws.Credentials{AccessKeyID: aws.ToString(session.Credentials.AccessKeyId), SecretAccessKey: aws.ToString(session.Credentials.SecretAccessKey), SessionToken: aws.ToString(session.Credentials.SessionToken)}, nil
	})
	sessionClient := sts.NewFromConfig(sessionConfig, func(o *sts.Options) { o.BaseEndpoint = aws.String(b.STSEndpoint) })
	_, err = sessionClient.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	add("operator-session-identity", err == nil)
	for _, service := range []string{"iam", "sts"} {
		health, wire, good := fetchDiagnostics(ctx, client, b, service)
		hidden := true
		for _, value := range secrets {
			if value == "" || bytes.Contains(wire, []byte(value)) {
				hidden = false
			}
		}
		expected := diagnosticObjects{Users: 1, Roles: 1, Keys: 2, LiveSessions: 1, RetainedSessions: 1}
		add("operator-"+service+"-live-counts-and-redaction", good && hidden && health.Objects == expected)
		if service == "iam" {
			add("operator-iam-completed-counts", good && health.Counters.Requests == beforeIAM.Counters.Requests+3 && health.Counters.QuotaDenials == beforeIAM.Counters.QuotaDenials+1 && health.Counters.Actions["CreateAccessKey"] == beforeIAM.Counters.Actions["CreateAccessKey"]+2)
		} else {
			add("operator-sts-completed-counts", good && health.Counters.Requests == beforeSTS.Counters.Requests+4 && health.Counters.Rejections["authentication"] == beforeSTS.Counters.Rejections["authentication"]+1)
		}
	}
	for _, tc := range []struct {
		method, suffix string
		status         int
	}{{"POST", "", 405}, {"GET", "?unexpected=synthetic-private-canary", 400}} {
		request, _ := http.NewRequestWithContext(ctx, tc.method, b.STSEndpoint+"/health"+tc.suffix, nil)
		response, err := client.Do(request)
		good := err == nil && response.StatusCode == tc.status
		if response != nil {
			wire, readErr := io.ReadAll(io.LimitReader(response.Body, 32<<10+1))
			closeErr := response.Body.Close()
			good = good && readErr == nil && closeErr == nil && len(wire) <= 32<<10 && !bytes.Contains(wire, []byte("canary"))
		}
		add("operator-health-rejects-"+strings.ToLower(tc.method), good)
	}
	return
}
