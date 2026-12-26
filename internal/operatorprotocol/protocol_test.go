// SPDX-License-Identifier: BSD-3-Clause
package operatorprotocol_test

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
	op "github.com/gonz0w/aervium-core/internal/operatorprotocol"
)

func configBytes(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("../../docs/milestones/M2-bootstrap-control-plane/config-target-v1.example.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func config(t *testing.T) *durableconfig.Config {
	t.Helper()
	c, e := durableconfig.Parse(configBytes(t))
	if e != nil {
		t.Fatal(e)
	}
	return c
}
func request(t *testing.T, action string) *op.Request {
	t.Helper()
	r, e := op.DecodeRequest([]string{action, "--config", "/usr/local/etc/aervium-control/config-v1.json"}, configBytes(t), nil)
	if e != nil {
		t.Fatal(e)
	}
	return r
}

func TestExactRequestAndExistingConfigBinding(t *testing.T) {
	for _, a := range []string{"install", "provision", "start", "status"} {
		r := request(t, a)
		if string(r.Action()) != a {
			t.Fatal("action mismatch")
		}
		c, e := r.Config()
		if e != nil {
			t.Fatal(e)
		}
		if _, e = c.Values(); e != nil {
			t.Fatal(e)
		}
	}
	bad := [][]string{nil, {"provision"}, {"provision", "--config"}, {"unknown", "--config", "/usr/local/etc/aervium-control/config-v1.json"}, {"status", "--config=/usr/local/etc/aervium-control/config-v1.json"}, {"--config", "/usr/local/etc/aervium-control/config-v1.json", "status"}, {"status", "-c", "/usr/local/etc/aervium-control/config-v1.json"}, {"status", "--config", "relative"}, {"status", "--config", "/usr/local/etc/aervium-control/other.json"}, {"status", "--config", "/usr/local/etc/aervium-control/config-v1.json", "--force"}, {"status", "--config", "/usr/local/etc/aervium-control/../config-v1.json"}}
	for i, args := range bad {
		if _, e := op.DecodeRequest(args, configBytes(t), nil); e != op.ErrProtocol {
			t.Fatalf("bad request %d admitted", i)
		}
	}
	good := []string{"status", "--config", "/usr/local/etc/aervium-control/config-v1.json"}
	for _, env := range [][]string{{"PG="}, {"PGUNKNOWN=DO_NOT_DISCLOSE"}, {"PGPASSWORD=DO_NOT_DISCLOSE"}} {
		if _, e := op.DecodeRequest(good, configBytes(t), env); e != op.ErrProtocol {
			t.Fatal("PG environment admitted")
		}
	}
	if _, e := op.DecodeRequest(good, configBytes(t), []string{"pgPASSWORD=not-a-PG-name"}); e != nil {
		t.Fatal(e)
	}
	for _, b := range [][]byte{nil, []byte("DO_NOT_DISCLOSE"), bytes.Replace(configBytes(t), []byte(`"version":1`), []byte(`"version":2`), 1), bytes.Replace(configBytes(t), []byte(`"version":1`), []byte(`"version":1,"version":1`), 1)} {
		if _, e := op.DecodeRequest(good, b, nil); e != op.ErrProtocol {
			t.Fatal("bad config admitted")
		}
	}
	var zero op.Request
	if zero.Action() != "" {
		t.Fatal("zero action")
	}
	if _, e := zero.Config(); e != op.ErrProtocol {
		t.Fatal("zero config")
	}
}

const profileLiteral = `{"format":"aervium-bootstrap-profile","version":1,"environment_id":"000102030405060708090a0b0c0d0e0f","account":"111111111111","region":"us-east-1","iam_endpoint":"https://127.0.0.1:18443","sts_endpoint":"https://127.0.0.1:18444","ca_der":"MAA=","access_key_id":"AKIA` + `ABCDEFGHIJKLMNOP","secret_access_key":"AAECAwQFBg` + `cICQoLDA0O` + `DxAREhMUFR` + `YXGBkaGxwd"}` + "\n"

func profileInput() op.ProfileInput {
	// Public-pattern bytes only. 30 00 is a shape fixture, not a valid CA/custody claim.
	return op.ProfileInput{EnvironmentID: "000102030405060708090a0b0c0d0e0f", PublicCADER: []byte{0x30, 0}, AccessKeyID: "AKIA" + "ABCDEFGHIJKLMNOP", SecretAccessKey: "AAECAwQFBg" + "cICQoLDA0O" + "DxAREhMUFR" + "YXGBkaGxwd"}
}
func TestProfileIndependentLiteralAndStrictParsing(t *testing.T) {
	p, e := op.NewProfile(config(t), profileInput())
	if e != nil {
		t.Fatal(e)
	}
	got, e := p.Marshal()
	if e != nil || string(got) != profileLiteral {
		t.Fatal("profile differs from independent literal")
	}
	parsed, e := op.ParseProfile([]byte(profileLiteral))
	if e != nil {
		t.Fatal(e)
	}
	if e = parsed.CheckConfig(config(t)); e != nil {
		t.Fatal(e)
	}
	// The admitted profile encoding is exact, including member order and one LF.
	for _, alternate := range []string{
		strings.Replace(profileLiteral, `"format":"aervium-bootstrap-profile","version":1`, `"version":1, "format":"aervium-bootstrap-profile"`, 1),
		strings.TrimSuffix(profileLiteral, "\n"), profileLiteral + "\n", " " + profileLiteral,
	} {
		if _, e := op.ParseProfile([]byte(alternate)); e != op.ErrProtocol {
			t.Fatal("noncanonical profile admitted")
		}
	}
	var zero op.Profile
	if _, e = zero.Marshal(); e != op.ErrProtocol {
		t.Fatal("zero profile admitted")
	}
	if e = zero.CheckConfig(config(t)); e != op.ErrProtocol {
		t.Fatal("zero profile bound")
	}
	if _, e = op.NewProfile(nil, profileInput()); e != op.ErrProtocol {
		t.Fatal("nil config")
	}
}
func TestProfileRejectsMalformedOrForeignFields(t *testing.T) {
	edits := [][2]string{
		{`"version":1`, `"version":1.0`}, {`"version":1`, `"version":1e0`}, {`"version":1`, `"version":2`}, {`"version":1`, `"version":null`},
		{`"version":1`, `"version":1,"version":1`}, {`"version":1`, `"version":1,"ver\u0073ion":1`}, {`"version":1`, `"version":1,"extra":"DO_NOT_DISCLOSE"`},
		{`"region":"us-east-1"`, `"region":{}`}, {`"region":"us-east-1"`, `"region":"foreign"`},
		{`"environment_id":"000102030405060708090a0b0c0d0e0f"`, `"environment_id":"00000000000000000000000000000000"`},
		{`"environment_id":"000102030405060708090a0b0c0d0e0f"`, `"environment_id":"000102030405060708090A0B0C0D0E0F"`},
		{`"account":"111111111111"`, `"account":"111"`}, {`"iam_endpoint":"https://127.0.0.1:18443"`, `"iam_endpoint":"http://127.0.0.1:18443"`},
		{`"iam_endpoint":"https://127.0.0.1:18443"`, `"iam_endpoint":"https://localhost:18443"`},
		{`"iam_endpoint":"https://127.0.0.1:18443"`, `"iam_endpoint":"https://127.0.0.1:018443"`},
		{`"iam_endpoint":"https://127.0.0.1:18443"`, `"iam_endpoint":"https://127.0.0.1:1023"`},
		{`"iam_endpoint":"https://127.0.0.1:18443"`, `"iam_endpoint":"https://127.0.0.1:65536"`},
		{`"sts_endpoint":"https://127.0.0.1:18444"`, `"sts_endpoint":"https://127.0.0.1:18443"`},
		{`"ca_der":"MAA="`, `"ca_der":"MAA"`}, {`"ca_der":"MAA="`, `"ca_der":"MAB="`},
		{`"access_key_id":"AKIA` + `ABCDEFGHIJKLMNOP"`, `"access_key_id":"AKIA` + `0123456789ABCDEF"`},
		{`"access_key_id":"AKIA` + `ABCDEFGHIJKLMNOP"`, `"access_key_id":"ASIA` + `ABCDEFGHIJKLMNOP"`},
		{`"secret_access_key":"AAECAwQFBg` + `cICQoLDA0O` + `DxAREhMUFR` + `YXGBkaGxwd"`, `"secret_access_key":"DO_NOT_DISCLOSE"`},
	}
	for i, e := range edits {
		b := strings.Replace(profileLiteral, e[0], e[1], 1)
		if b == profileLiteral {
			t.Fatal("missing fixture edit")
		}
		if _, err := op.ParseProfile([]byte(b)); err != op.ErrProtocol {
			t.Fatalf("edit %d admitted", i)
		}
	}
	for _, b := range [][]byte{nil, []byte(profileLiteral + `{}`), append([]byte{0xef, 0xbb, 0xbf}, []byte(profileLiteral)...), append([]byte{0xff}, []byte(profileLiteral)...), []byte(strings.Repeat(" ", op.MaxProfileBytes+1))} {
		if _, e := op.ParseProfile(b); e != op.ErrProtocol {
			t.Fatal("malformed document admitted")
		}
	}
	foreign := strings.Replace(profileLiteral, `"account":"111111111111"`, `"account":"222222222222"`, 1)
	p, e := op.ParseProfile([]byte(foreign))
	if e != nil {
		t.Fatal(e)
	}
	if e = p.CheckConfig(config(t)); e != op.ErrProtocol {
		t.Fatal("foreign profile bound")
	}
	for _, n := range []int{0, 8193} {
		v := profileInput()
		v.PublicCADER = make([]byte, n)
		if _, e := op.NewProfile(config(t), v); e != op.ErrProtocol {
			t.Fatal("invalid DER byte bound")
		}
	}
	v := profileInput()
	v.PublicCADER = make([]byte, 8192)
	p, e = op.NewProfile(config(t), v)
	if e != nil {
		t.Fatal(e)
	}
	b, e := p.Marshal()
	if e != nil || len(b) > op.MaxProfileBytes {
		t.Fatal("valid max DER failed")
	}
}

func TestLiteralResultsAndFailureCategories(t *testing.T) {
	cases := []struct {
		action string
		state  op.ResultState
		want   string
	}{
		{"provision", op.Provisioned, `{"format":"aervium-operator-result","version":1,"action":"provision","state":"provisioned","profile_path":"/var/db/aervium-profiles/bootstrap-v1.json"}` + "\n"},
		{"status", op.Compatible, `{"format":"aervium-operator-result","version":1,"action":"status","state":"compatible"}` + "\n"},
		{"start", op.Stopped, `{"format":"aervium-operator-result","version":1,"action":"start","state":"stopped"}` + "\n"},
	}
	for _, c := range cases {
		got, e := op.EncodeResult(request(t, c.action), c.state)
		if e != nil || string(got) != c.want {
			t.Fatal("result differs from literal")
		}
	}
	for action, want := range map[string]op.ResultState{
		"install": op.Installed, "provision": op.Provisioned,
		"start": op.Stopped, "status": op.Compatible,
	} {
		r := request(t, action)
		for _, state := range []op.ResultState{"", op.Installed, op.Provisioned, op.Compatible, op.Stopped, "healthy"} {
			if state == want {
				continue // Exact success bytes are checked above and in TestInstallOperatorPureExplicitResult.
			}
			if got, err := op.EncodeResult(r, state); err != op.ErrProtocol || len(got) != 0 {
				t.Fatalf("invalid result for %s with state %q", action, state)
			}
		}
	}
	if _, e := op.EncodeResult(nil, op.Provisioned); e != op.ErrProtocol {
		t.Fatal("nil request")
	}
	for _, f := range []op.Failure{op.InvalidInput, op.NotAuthorized, op.Busy, op.Incompatible, op.Unavailable, op.RecoveryRequired} {
		b, exit, e := op.EncodeFailure(f)
		want := 2
		if f == op.RecoveryRequired {
			want = 3
		}
		if e != nil || exit != want || string(b) != string(f)+"\n" {
			t.Fatal("failure contract")
		}
	}
	if _, _, e := op.EncodeFailure("DO_NOT_DISCLOSE"); e != op.ErrProtocol {
		t.Fatal("unknown failure admitted")
	}
}

func TestDetachedBootstrapStatesAndStickyUnknown(t *testing.T) {
	base := op.Snapshot{Installation: op.Complete, Bindings: op.Complete, Catalog: op.Complete, CleanupConfirmed: true, ExpectedEnvironmentID: "000102030405060708090a0b0c0d0e0f", EnvironmentID: "000102030405060708090a0b0c0d0e0f", ExpectedAccountID: "111111111111", AccountID: "111111111111"}
	cases := []struct {
		k, r, a, p op.Presence
		want       op.Classification
	}{
		{op.Absent, op.Absent, op.Absent, op.Absent, op.InstalledEmpty},
		{op.Complete, op.Absent, op.Absent, op.Absent, op.KeyOnly},
		{op.Complete, op.Complete, op.Absent, op.Absent, op.RegisteredOnly},
		{op.Complete, op.Complete, op.Complete, op.Absent, op.CommittedUndelivered},
		{op.Complete, op.Complete, op.Complete, op.Complete, op.CompleteProfile},
		{op.Absent, op.Complete, op.Absent, op.Absent, op.NeedsRecovery},
		{op.Complete, op.Absent, op.Complete, op.Absent, op.NeedsRecovery},
		{op.Complete, op.Complete, op.Absent, op.Complete, op.NeedsRecovery},
	}
	for _, c := range cases {
		s := base
		s.Key = c.k
		s.Registration = c.r
		s.Account = c.a
		s.Profile = c.p
		if c.k == op.Complete {
			s.ExpectedKeyID = "101112131415161718191a1b1c1d1e1f"
			s.KeyID = s.ExpectedKeyID
		}
		if c.r == op.Complete {
			s.LifetimeCount = 1
			s.AttemptRows = 1
			s.WatermarkSeconds = 1760000000
		}
		got, e := op.Classify(s)
		if e != nil || got != c.want {
			t.Fatal("state classification")
		}
		for _, s := range []op.Snapshot{s} {
			s.RetainedFailure = true
			if got, e := op.Classify(s); e != nil || got != op.NeedsRecovery {
				t.Fatal("retained uncertainty cleared")
			}
		}
	}
	for _, v := range []op.Presence{op.Invalid, op.Unknown} {
		s := base
		s.Key = v
		if got, e := op.Classify(s); e != nil || got != op.NeedsRecovery {
			t.Fatal("bad key classified usable")
		}
	}
	s := base
	s.Catalog = op.Unknown
	if got, e := op.Classify(s); e != nil || got != op.NeedsRecovery {
		t.Fatal("unknown catalog classified fresh")
	}
	s = base
	s.Installation = op.Absent
	if got, e := op.Classify(s); e != nil || got != op.NotCompatible {
		t.Fatal("missing installation classified fresh")
	}
	s = base
	s.CleanupConfirmed = false
	if got, e := op.Classify(s); e != nil || got != op.NeedsRecovery {
		t.Fatal("cleanup uncertainty cleared")
	}
	s = base
	s.Registration = op.Presence(255)
	if _, e := op.Classify(s); e != op.ErrProtocol {
		t.Fatal("unknown enum admitted")
	}
}
func TestRedactedFormattingAndDetachedCopies(t *testing.T) {
	input := profileInput()
	input.SecretAccessKey = "DO_NOT_DISCLOSE"
	for _, v := range []any{input, request(t, "provision"), op.Snapshot{RetainedFailure: true}} {
		for _, f := range []string{"%v", "%+v", "%#v"} {
			s := fmt.Sprintf(f, v)
			if strings.Contains(s, "DO_NOT_DISCLOSE") || strings.Contains(s, "config-v1.json") {
				t.Fatal("format leaked input")
			}
		}
	}
	p, e := op.NewProfile(config(t), profileInput())
	if e != nil {
		t.Fatal(e)
	}
	for _, f := range []string{"%v", "%+v", "%#v"} {
		if strings.Contains(fmt.Sprintf(f, p), "AAECAwQF") {
			t.Fatal("format leaked secret")
		}
	}
	b, e := p.Marshal()
	if e != nil {
		t.Fatal(e)
	}
	b[0] = 'X'
	next, e := p.Marshal()
	if e != nil || string(next) != profileLiteral {
		t.Fatal("returned bytes alias profile")
	}
}

// A delivered profile cannot compensate for missing installation evidence.
func TestFirstProvisionRequiresInstallationEvidence(t *testing.T) {
	const env = "000102030405060708090a0b0c0d0e0f"
	const key = "101112131415161718191a1b1c1d1e1f"
	base := op.Snapshot{
		Installation: op.Complete, Bindings: op.Complete, Catalog: op.Complete,
		Key: op.Complete, Registration: op.Complete, Account: op.Complete, Profile: op.Complete,
		ExpectedEnvironmentID: env, EnvironmentID: env, ExpectedAccountID: "111111111111", AccountID: "111111111111",
		ExpectedKeyID: key, KeyID: key, LifetimeCount: 1, AttemptRows: 1, AttemptCount: 4,
		WatermarkSeconds: 1760000000, CleanupConfirmed: true,
	}
	if got, err := op.ClassifyFirstProvision(base); err != nil || got != op.CompleteProfile {
		t.Fatal("complete observation rejected")
	}
	for _, tc := range []struct {
		presence op.Presence
		want     op.Classification
	}{
		{op.Absent, op.NotCompatible},
		{op.Invalid, op.NotCompatible},
		{op.Unknown, op.NeedsRecovery},
	} {
		s := base
		for field, value := range map[string]*op.Presence{
			"installation": &s.Installation, "bindings": &s.Bindings, "catalog": &s.Catalog,
		} {
			*value = tc.presence
			if got, err := op.ClassifyFirstProvision(s); err != nil || got != tc.want {
				t.Fatalf("%s presence %d: got %q, want %q", field, tc.presence, got, tc.want)
			}
			*value = op.Complete
		}
	}
}

func TestSnapshotContextCounterAndTimeBoundaries(t *testing.T) {
	good := op.Snapshot{Installation: op.Complete, Bindings: op.Complete, Catalog: op.Complete, Key: op.Complete, Registration: op.Complete, Account: op.Complete, Profile: op.Complete, CleanupConfirmed: true, ExpectedEnvironmentID: "000102030405060708090a0b0c0d0e0f", EnvironmentID: "000102030405060708090a0b0c0d0e0f", ExpectedAccountID: "111111111111", AccountID: "111111111111", ExpectedKeyID: "101112131415161718191a1b1c1d1e1f", KeyID: "101112131415161718191a1b1c1d1e1f", LifetimeCount: 1, AttemptRows: 1, WatermarkSeconds: 1760000000}
	changes := []func(*op.Snapshot){
		func(s *op.Snapshot) { s.AccountID = "222222222222" }, func(s *op.Snapshot) { s.ExpectedAccountID = "111" },
		func(s *op.Snapshot) { s.EnvironmentID = "101112131415161718191a1b1c1d1e1f" }, func(s *op.Snapshot) { s.ExpectedEnvironmentID = "00000000000000000000000000000000" },
		func(s *op.Snapshot) { s.KeyID = "202122232425262728292a2b2c2d2e2f" }, func(s *op.Snapshot) { s.ExpectedKeyID = "101112131415161718191A1B1C1D1E1F" },
		func(s *op.Snapshot) { s.LifetimeCount = 4097 }, func(s *op.Snapshot) { s.AttemptRows = 4097 }, func(s *op.Snapshot) { s.AttemptRows = 0 }, func(s *op.Snapshot) { s.LifetimeCount = 0 },
		func(s *op.Snapshot) { s.AttemptCount = 1<<24 + 1 }, func(s *op.Snapshot) { s.WatermarkSeconds = -1 }, func(s *op.Snapshot) { s.WatermarkSeconds = 253402300800 }, func(s *op.Snapshot) { s.WatermarkNanoseconds = 1000000000 },
	}
	for i, change := range changes {
		s := good
		change(&s)
		got, e := op.Classify(s)
		if e != nil || (got != op.NeedsRecovery && got != op.NotCompatible) {
			t.Fatalf("bad snapshot %d admitted", i)
		}
	}
	good.AttemptCount = 1 << 24
	good.LifetimeCount = 4096
	good.AttemptRows = 4096
	good.WatermarkSeconds = 253402300799
	good.WatermarkNanoseconds = 999999999
	if got, e := op.Classify(good); e != nil || got != op.CompleteProfile {
		t.Fatal("inclusive bounds rejected")
	}
}

func TestRequestConfigCopiesCannotReplaceOriginalBinding(t *testing.T) {
	want := `{"format":"aervium-operator-result","version":1,"action":"provision","state":"provisioned","profile_path":"/var/db/aervium-profiles/bootstrap-v1.json"}` + "\n"
	foreignBytes := bytes.ReplaceAll(configBytes(t), []byte("/usr/local/etc/aervium-control"), []byte("/usr/local/etc/foreign-control"))
	foreignBytes = bytes.ReplaceAll(foreignBytes, []byte("/var/db/aervium-profiles"), []byte("/var/db/foreign-profiles"))
	foreign, e := durableconfig.Parse(foreignBytes)
	if e != nil {
		t.Fatal(e)
	}
	for name, replacement := range map[string]durableconfig.Config{"zero": {}, "foreign": *foreign} {
		t.Run(name, func(t *testing.T) {
			r := request(t, "provision")
			returned, e := r.Config()
			if e != nil {
				t.Fatal(e)
			}
			*returned = replacement
			original, e := r.Config()
			if e != nil {
				t.Fatal("returned copy invalidated request")
			}
			path, _, e := original.ControlFiles()
			if e != nil || path != "/usr/local/etc/aervium-control/config-v1.json" {
				t.Fatal("returned copy replaced original config binding")
			}
			got, e := op.EncodeResult(r, op.Provisioned)
			if e != nil || string(got) != want {
				t.Fatal("returned copy replaced original profile path")
			}
		})
	}
}
