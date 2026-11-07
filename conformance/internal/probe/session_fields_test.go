// SPDX-License-Identifier: BSD-3-Clause
package probe

import (
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	ststypes "github.com/aws/aws-sdk-go-v2/service/sts/types"
)

func syntheticSession(expiration time.Time) *sts.AssumeRoleOutput {
	return &sts.AssumeRoleOutput{
		Credentials:     &ststypes.Credentials{AccessKeyId: aws.String(strings.Repeat("K", 20)), SecretAccessKey: aws.String(strings.Repeat("s", 40)), SessionToken: aws.String(strings.Repeat("t", 40)), Expiration: &expiration},
		AssumedRoleUser: &ststypes.AssumedRoleUser{Arn: aws.String("arn:aws:sts::123456789012:assumed-role/reader/session"), AssumedRoleId: aws.String("known-role-id:session")},
		//lint:ignore SA1019 M1 explicitly tests the approved legacy wire field.
		PackedPolicySize: aws.Int32(0),
	}
}

func TestSessionFieldRegressions(t *testing.T) {
	started := time.Date(2026, 10, 4, 0, 0, 0, 800000000, time.UTC)
	finished := started.Add(1200 * time.Millisecond)
	check := func(out *sts.AssumeRoleOutput) bool {
		return sessionFields(out, "123456789012", "reader", "known-role-id", "session", 3600, started, finished)
	}
	for _, duration := range []int32{900, 3600, 7200, 43200} {
		for _, issuance := range []time.Time{started.Truncate(time.Second), started, finished} {
			out := syntheticSession(issuance.Add(time.Duration(duration) * time.Second))
			if !sessionFields(out, "123456789012", "reader", "known-role-id", "session", duration, started, finished) {
				t.Fatal("STS-SESSION-001: valid duration or call-interval boundary rejected")
			}
		}
	}
	for _, tc := range []struct {
		name   string
		mutate func(*sts.AssumeRoleOutput)
	}{
		{"missing-credentials", func(v *sts.AssumeRoleOutput) { v.Credentials = nil }},
		{"missing-role-user", func(v *sts.AssumeRoleOutput) { v.AssumedRoleUser = nil }},
		{"missing-key", func(v *sts.AssumeRoleOutput) { v.Credentials.AccessKeyId = nil }},
		{"short-key", func(v *sts.AssumeRoleOutput) { v.Credentials.AccessKeyId = aws.String("short") }},
		{"long-key", func(v *sts.AssumeRoleOutput) { v.Credentials.AccessKeyId = aws.String(strings.Repeat("K", 21)) }},
		{"missing-secret", func(v *sts.AssumeRoleOutput) { v.Credentials.SecretAccessKey = nil }},
		{"short-secret", func(v *sts.AssumeRoleOutput) { v.Credentials.SecretAccessKey = aws.String("short") }},
		{"long-secret", func(v *sts.AssumeRoleOutput) { v.Credentials.SecretAccessKey = aws.String(strings.Repeat("s", 41)) }},
		{"missing-token", func(v *sts.AssumeRoleOutput) { v.Credentials.SessionToken = nil }},
		{"short-token", func(v *sts.AssumeRoleOutput) { v.Credentials.SessionToken = aws.String(strings.Repeat("t", 39)) }},
		{"missing-expiration", func(v *sts.AssumeRoleOutput) { v.Credentials.Expiration = nil }},
		{"zero-expiration", func(v *sts.AssumeRoleOutput) { v.Credentials.Expiration = aws.Time(time.Time{}) }},
		{"non-utc-expiration", func(v *sts.AssumeRoleOutput) {
			v.Credentials.Expiration = aws.Time(v.Credentials.Expiration.In(time.FixedZone("synthetic", 3600)))
		}},
		{"too-early", func(v *sts.AssumeRoleOutput) {
			v.Credentials.Expiration = aws.Time(started.Truncate(time.Second).Add(time.Hour - time.Nanosecond))
		}},
		{"too-late", func(v *sts.AssumeRoleOutput) {
			v.Credentials.Expiration = aws.Time(finished.Add(time.Hour + time.Nanosecond))
		}},
		{"missing-role-id", func(v *sts.AssumeRoleOutput) { v.AssumedRoleUser.AssumedRoleId = nil }},
		{"wrong-role-id", func(v *sts.AssumeRoleOutput) {
			v.AssumedRoleUser.AssumedRoleId = aws.String("different-role-id:session")
		}},
		{"wrong-session-id", func(v *sts.AssumeRoleOutput) { v.AssumedRoleUser.AssumedRoleId = aws.String("known-role-id:other") }},
		{"missing-arn", func(v *sts.AssumeRoleOutput) { v.AssumedRoleUser.Arn = nil }},
		{"foreign-account", func(v *sts.AssumeRoleOutput) {
			v.AssumedRoleUser.Arn = aws.String("arn:aws:sts::999999999999:assumed-role/reader/session")
		}},
		{"wrong-role-name", func(v *sts.AssumeRoleOutput) {
			v.AssumedRoleUser.Arn = aws.String("arn:aws:sts::123456789012:assumed-role/other/session")
		}},
		{"wrong-session-arn", func(v *sts.AssumeRoleOutput) {
			v.AssumedRoleUser.Arn = aws.String("arn:aws:sts::123456789012:assumed-role/reader/other")
		}},
		{"iam-role-arn", func(v *sts.AssumeRoleOutput) {
			v.AssumedRoleUser.Arn = aws.String("arn:aws:iam::123456789012:role/reader")
		}},
		{"missing-packed-size", func(v *sts.AssumeRoleOutput) {
			//lint:ignore SA1019 M1 explicitly tests the approved legacy wire field.
			v.PackedPolicySize = nil
		}},
		{"nonzero-packed-size", func(v *sts.AssumeRoleOutput) {
			//lint:ignore SA1019 M1 explicitly tests the approved legacy wire field.
			v.PackedPolicySize = aws.Int32(1)
		}},
		{"optional-token-size", func(v *sts.AssumeRoleOutput) { v.SessionTokenSize = aws.Int32(0) }},
		{"optional-token-utilization", func(v *sts.AssumeRoleOutput) { v.SessionTokenUtilization = aws.Int32(0) }},
		{"optional-source-identity", func(v *sts.AssumeRoleOutput) { v.SourceIdentity = aws.String("") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := syntheticSession(started.Truncate(time.Second).Add(time.Hour))
			tc.mutate(out)
			if check(out) {
				t.Fatal("STS-SESSION-001: corrupt session result accepted")
			}
		})
	}
	out := syntheticSession(started.Add(time.Hour))
	if check(nil) || sessionFields(out, "123456789012", "reader", "known-role-id", "session", 899, started, finished) ||
		sessionFields(out, "123456789012", "reader", "known-role-id", "session", 43201, started, finished) ||
		sessionFields(out, "123456789012", "reader", "known-role-id", "session", 3600, time.Time{}, finished) ||
		sessionFields(out, "123456789012", "reader", "known-role-id", "session", 3600, started, time.Time{}) ||
		sessionFields(out, "123456789012", "reader", "known-role-id", "session", 3600, finished, started) {
		t.Fatal("STS-SESSION-001: invalid expectation interval or duration accepted")
	}
}

func TestDistinctSessionCredentials(t *testing.T) {
	previous := syntheticSession(time.Date(2026, 10, 4, 1, 0, 0, 0, time.UTC))
	fresh := func() *sts.AssumeRoleOutput {
		out := syntheticSession(*previous.Credentials.Expiration)
		out.Credentials.AccessKeyId = aws.String(strings.Repeat("L", 20))
		out.Credentials.SecretAccessKey = aws.String(strings.Repeat("u", 40))
		out.Credentials.SessionToken = aws.String(strings.Repeat("v", 40))
		return out
	}
	if !distinctSessionCredentials(fresh(), previous) {
		t.Fatal("STS-SESSION-001: distinct issuance rejected")
	}
	for _, tc := range []struct {
		name   string
		mutate func(*sts.AssumeRoleOutput)
	}{
		{"reused-key", func(v *sts.AssumeRoleOutput) { v.Credentials.AccessKeyId = previous.Credentials.AccessKeyId }},
		{"reused-secret", func(v *sts.AssumeRoleOutput) { v.Credentials.SecretAccessKey = previous.Credentials.SecretAccessKey }},
		{"reused-token", func(v *sts.AssumeRoleOutput) { v.Credentials.SessionToken = previous.Credentials.SessionToken }},
		{"missing-key", func(v *sts.AssumeRoleOutput) { v.Credentials.AccessKeyId = nil }},
		{"missing-secret", func(v *sts.AssumeRoleOutput) { v.Credentials.SecretAccessKey = nil }},
		{"missing-token", func(v *sts.AssumeRoleOutput) { v.Credentials.SessionToken = nil }},
		{"missing-credentials", func(v *sts.AssumeRoleOutput) { v.Credentials = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := fresh()
			tc.mutate(out)
			if distinctSessionCredentials(out, previous) || distinctSessionCredentials(previous, out) {
				t.Fatal("STS-SESSION-001: reused or incomplete credentials accepted")
			}
		})
	}
	if distinctSessionCredentials(nil, previous) || distinctSessionCredentials(previous, nil) {
		t.Fatal("STS-SESSION-001: missing issuance accepted")
	}
}
