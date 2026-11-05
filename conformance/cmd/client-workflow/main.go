// SPDX-License-Identifier: BSD-3-Clause
// Manual private stdin/stdout IPC for the pinned official SDK; never log its output.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
	"time"
)

type request struct {
	Operation   string          `json:"operation"`
	Parameters  json.RawMessage `json:"parameters"`
	Credentials struct {
		Key    string `json:"key"`
		Secret string `json:"secret"`
		Token  string `json:"token"`
	} `json:"credentials"`
	CA string `json:"ca"`
}
type receipt struct {
	Result any    `json:"result"`
	Code   string `json:"code"`
	Status int    `json:"status"`
}

func invoke(ctx context.Context, r request) (any, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(r.CA)) || r.Credentials.Key == "" || r.Credentials.Secret == "" {
		return nil, errors.New("invalid private input")
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool},
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" || (address != "127.0.0.1:19443" && address != "127.0.0.1:19444") {
				return nil, errors.New("destination rejected")
			}
			return dialer.DialContext(ctx, network, address)
		}, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 5 * time.Second}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	config := aws.Config{Region: "us-east-1", HTTPClient: client, RetryMaxAttempts: 1, Credentials: credentials.NewStaticCredentialsProvider(r.Credentials.Key, r.Credentials.Secret, r.Credentials.Token)}
	a := iam.NewFromConfig(config, func(o *iam.Options) { o.BaseEndpoint = aws.String("https://127.0.0.1:19443") })
	s := sts.NewFromConfig(config, func(o *sts.Options) { o.BaseEndpoint = aws.String("https://127.0.0.1:19444") })
	switch r.Operation {
	case "GetCallerIdentity":
		var input sts.GetCallerIdentityInput
		if err := decode(r.Parameters, &input); err != nil {
			return nil, err
		}
		return s.GetCallerIdentity(ctx, &input)
	case "AssumeRole":
		var input sts.AssumeRoleInput
		if err := decode(r.Parameters, &input); err != nil {
			return nil, err
		}
		return s.AssumeRole(ctx, &input)
	case "CreateUser":
		var input iam.CreateUserInput
		if err := decode(r.Parameters, &input); err != nil {
			return nil, err
		}
		return a.CreateUser(ctx, &input)
	case "GetUser":
		var input iam.GetUserInput
		if err := decode(r.Parameters, &input); err != nil {
			return nil, err
		}
		return a.GetUser(ctx, &input)
	case "ListUsers":
		var input iam.ListUsersInput
		if err := decode(r.Parameters, &input); err != nil {
			return nil, err
		}
		return a.ListUsers(ctx, &input)
	case "DeleteUser":
		var input iam.DeleteUserInput
		if err := decode(r.Parameters, &input); err != nil {
			return nil, err
		}
		return a.DeleteUser(ctx, &input)
	case "PutUserPolicy":
		var input iam.PutUserPolicyInput
		if err := decode(r.Parameters, &input); err != nil {
			return nil, err
		}
		return a.PutUserPolicy(ctx, &input)
	case "DeleteUserPolicy":
		var input iam.DeleteUserPolicyInput
		if err := decode(r.Parameters, &input); err != nil {
			return nil, err
		}
		return a.DeleteUserPolicy(ctx, &input)
	case "ListUserPolicies":
		var input iam.ListUserPoliciesInput
		if err := decode(r.Parameters, &input); err != nil {
			return nil, err
		}
		return a.ListUserPolicies(ctx, &input)
	case "CreateAccessKey":
		var input iam.CreateAccessKeyInput
		if err := decode(r.Parameters, &input); err != nil {
			return nil, err
		}
		return a.CreateAccessKey(ctx, &input)
	case "ListAccessKeys":
		var input iam.ListAccessKeysInput
		if err := decode(r.Parameters, &input); err != nil {
			return nil, err
		}
		return a.ListAccessKeys(ctx, &input)
	case "UpdateAccessKey":
		var input iam.UpdateAccessKeyInput
		if err := decode(r.Parameters, &input); err != nil {
			return nil, err
		}
		return a.UpdateAccessKey(ctx, &input)
	case "DeleteAccessKey":
		var input iam.DeleteAccessKeyInput
		if err := decode(r.Parameters, &input); err != nil {
			return nil, err
		}
		return a.DeleteAccessKey(ctx, &input)
	case "CreateRole":
		var input iam.CreateRoleInput
		if err := decode(r.Parameters, &input); err != nil {
			return nil, err
		}
		return a.CreateRole(ctx, &input)
	case "GetRole":
		var input iam.GetRoleInput
		if err := decode(r.Parameters, &input); err != nil {
			return nil, err
		}
		return a.GetRole(ctx, &input)
	case "ListRoles":
		var input iam.ListRolesInput
		if err := decode(r.Parameters, &input); err != nil {
			return nil, err
		}
		return a.ListRoles(ctx, &input)
	case "UpdateAssumeRolePolicy":
		var input iam.UpdateAssumeRolePolicyInput
		if err := decode(r.Parameters, &input); err != nil {
			return nil, err
		}
		return a.UpdateAssumeRolePolicy(ctx, &input)
	case "PutRolePolicy":
		var input iam.PutRolePolicyInput
		if err := decode(r.Parameters, &input); err != nil {
			return nil, err
		}
		return a.PutRolePolicy(ctx, &input)
	case "ListRolePolicies":
		var input iam.ListRolePoliciesInput
		if err := decode(r.Parameters, &input); err != nil {
			return nil, err
		}
		return a.ListRolePolicies(ctx, &input)
	case "DeleteRolePolicy":
		var input iam.DeleteRolePolicyInput
		if err := decode(r.Parameters, &input); err != nil {
			return nil, err
		}
		return a.DeleteRolePolicy(ctx, &input)
	case "DeleteRole":
		var input iam.DeleteRoleInput
		if err := decode(r.Parameters, &input); err != nil {
			return nil, err
		}
		return a.DeleteRole(ctx, &input)
	default:
		return nil, errors.New("unsupported workflow operation")
	}
}
func decode(data []byte, into any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(into); err != nil {
		return errors.New("invalid private input")
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("trailing private input")
	}
	return nil
}
func run() error {
	if len(os.Args) != 1 {
		return errors.New("unexpected arguments")
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{}); err != nil {
		return err
	}
	data, err := io.ReadAll(io.LimitReader(os.Stdin, 65537))
	if err != nil || len(data) > 65536 {
		return errors.New("input limit")
	}
	var r request
	if err := decode(data, &r); err != nil {
		return err
	}
	if strings.ContainsRune(r.Credentials.Key+r.Credentials.Secret+r.Credentials.Token, '\x00') {
		return errors.New("invalid credentials")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	result, err := invoke(ctx, r)
	output := receipt{Result: result}
	if err != nil {
		var api smithy.APIError
		var response *smithyhttp.ResponseError
		if !errors.As(err, &api) || !errors.As(err, &response) {
			return errors.New("client request failed")
		}
		output.Result = map[string]any{}
		output.Code = api.ErrorCode()
		output.Status = response.HTTPStatusCode()
	}
	return json.NewEncoder(os.Stdout).Encode(output)
}
func main() {
	if run() != nil {
		_, _ = os.Stderr.WriteString("Private workflow SDK command failed.\n")
		os.Exit(1)
	}
}
