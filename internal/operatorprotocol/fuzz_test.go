// SPDX-License-Identifier: BSD-3-Clause
package operatorprotocol_test

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
	op "github.com/gonz0w/aervium-core/internal/operatorprotocol"
)

func FuzzOperatorProfile(f *testing.F) {
	for _, b := range [][]byte{[]byte(profileLiteral), nil, []byte("{}\n"), []byte(strings.Replace(profileLiteral, `"version":1`, `"version":1,"version":1`, 1)), []byte(strings.TrimSuffix(profileLiteral, "\n")), {0xff}, bytes.Repeat([]byte(" "), op.MaxProfileBytes+1)} {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		// The fuzz engine owns its arguments; mutate only a private copy below.
		b = bytes.Clone(b)
		original := string(b)
		p, err := op.ParseProfile(b)
		if err != nil {
			if err != op.ErrProtocol || p != nil {
				t.Fatal("non-fixed error or partial profile")
			}
			return
		}
		encoded, err := p.Marshal()
		if err != nil || len(b) > op.MaxProfileBytes || !bytes.Equal(encoded, b) {
			t.Fatal("noncanonical or unbounded profile")
		}
		// Decode independently: field order, scalar types and public byte grammars
		// must agree without reading the package's private representation.
		d := json.NewDecoder(bytes.NewReader(b))
		d.UseNumber()
		first, err := d.Token()
		if err != nil || first != json.Delim('{') {
			t.Fatal("accepted nonobject")
		}
		values := make(map[string]string)
		for _, key := range []string{"format", "version", "environment_id", "account", "region", "iam_endpoint", "sts_endpoint", "ca_der", "access_key_id", "secret_access_key"} {
			got, keyErr := d.Token()
			value, valueErr := d.Token()
			if keyErr != nil || valueErr != nil || got != key {
				t.Fatal("member order or type")
			}
			if key == "version" {
				if value != json.Number("1") {
					t.Fatal("version")
				}
			} else {
				text, ok := value.(string)
				if !ok {
					t.Fatal("nonstring member")
				}
				values[key] = text
			}
		}
		last, err := d.Token()
		if err != nil || last != json.Delim('}') || values["format"] != "aervium-bootstrap-profile" || values["region"] != "us-east-1" {
			t.Fatal("extra member or fixed context")
		}
		id, err := hex.DecodeString(values["environment_id"])
		if err != nil || len(id) != 16 || bytes.Equal(id, make([]byte, 16)) || hex.EncodeToString(id) != values["environment_id"] {
			t.Fatal("environment identity")
		}
		if len(values["account"]) != 12 || strings.Trim(values["account"], "0123456789") != "" {
			t.Fatal("account")
		}
		for _, key := range []string{"iam_endpoint", "sts_endpoint"} {
			u, err := url.Parse(values[key])
			if err != nil {
				t.Fatal("endpoint parse")
			}
			port, err := strconv.Atoi(u.Port())
			if err != nil || port < 1024 || port > 65535 || values[key] != "https://127.0.0.1:"+strconv.Itoa(port) {
				t.Fatal("endpoint context")
			}
		}
		if values["iam_endpoint"] == values["sts_endpoint"] {
			t.Fatal("endpoint separation")
		}
		key := values["access_key_id"]
		if len(key) != 20 || !strings.HasPrefix(key, "AKIA") {
			t.Fatal("key shape")
		}
		if decoded, err := base32.StdEncoding.DecodeString(key[4:]); err != nil || len(decoded) != 10 {
			t.Fatal("key alphabet")
		}
		for _, field := range []string{"ca_der", "secret_access_key"} {
			raw, err := base64.StdEncoding.Strict().DecodeString(values[field])
			if err != nil || base64.StdEncoding.EncodeToString(raw) != values[field] || (field == "ca_der" && (len(raw) < 1 || len(raw) > 8192)) || (field == "secret_access_key" && len(raw) != 30) {
				t.Fatal("base64 byte grammar")
			}
		}
		// Neither caller input nor returned bytes may replace retained profile data.
		clear(b)
		clear(encoded)
		again, err := p.Marshal()
		if err != nil || string(again) != original {
			t.Fatal("mutated profile")
		}
		if _, err := op.ParseProfile(again); err != nil {
			t.Fatal("unstable profile")
		}
	})
}

func FuzzOperatorRequest(f *testing.F) {
	fixture, err := os.ReadFile("../../docs/milestones/M2-bootstrap-control-plane/config-target-v1.example.json")
	if err != nil {
		f.Fatal(err)
	}
	const path = "/usr/local/etc/aervium-control/config-v1.json"
	for _, action := range []string{"provision", "start", "status", "", "--config"} {
		f.Add(fixture, action, path, "")
	}
	f.Add(fixture, "provision", path, "PGPASSWORD=DO_NOT_DISCLOSE")
	f.Add([]byte("{}"), "status", path, "")
	f.Fuzz(func(t *testing.T, b []byte, action, path, env string) {
		b = bytes.Clone(b)
		r, err := op.DecodeRequest([]string{action, "--config", path}, b, []string{env})
		if err != nil {
			if err != op.ErrProtocol || r != nil {
				t.Fatal("non-fixed error or partial request")
			}
			return
		}
		if action != "provision" && action != "start" && action != "status" || strings.HasPrefix(env, "PG") || string(r.Action()) != action {
			t.Fatal("action or environment binding")
		}
		c, err := durableconfig.Parse(b)
		if err != nil {
			t.Fatal("config admission mismatch")
		}
		v, err := c.Values()
		if err != nil || path != v.Paths.ControlDir+"/config-v1.json" || len(path) > 1023 {
			t.Fatal("control path binding")
		}
		states := map[string]op.ResultState{"provision": op.Provisioned, "status": op.Compatible, "start": op.Stopped}
		before, err := op.EncodeResult(r, states[action])
		if err != nil || len(before) > op.MaxResultBytes {
			t.Fatal("result admission")
		}
		returned, err := r.Config()
		if err != nil {
			t.Fatal("missing retained config")
		}
		*returned = durableconfig.Config{}
		clear(b)
		after, err := op.EncodeResult(r, states[action])
		if err != nil || !bytes.Equal(before, after) {
			t.Fatal("caller input replaced request binding")
		}
		copyConfig, err := r.Config()
		if err != nil {
			t.Fatal("lost config")
		}
		if after, err := copyConfig.Values(); err != nil || after != v {
			t.Fatal("lost original config values")
		}
	})
}

func FuzzOperatorSnapshot(f *testing.F) {
	for _, phase := range [][]byte{{0, 0, 0, 0}, {1, 0, 0, 0}, {1, 1, 0, 0}, {1, 1, 1, 0}, {1, 1, 1, 1}, {1, 1, 0, 1}, {255, 0, 0, 0}} {
		count := uint32(0)
		if phase[1] == 1 {
			count = 1
		}
		f.Add(phase, count, uint64(0), int64(0), int64(0))
	}
	f.Fuzz(func(t *testing.T, data []byte, count uint32, attempts uint64, seconds, nanos int64) {
		if len(data) != 4 {
			return
		}
		s := op.Snapshot{Installation: op.Complete, Bindings: op.Complete, Catalog: op.Complete, CleanupConfirmed: true,
			ExpectedEnvironmentID: "000102030405060708090a0b0c0d0e0f", EnvironmentID: "000102030405060708090a0b0c0d0e0f", ExpectedAccountID: "111111111111", AccountID: "111111111111",
			Key: op.Presence(data[0]), Registration: op.Presence(data[1]), Account: op.Presence(data[2]), Profile: op.Presence(data[3]),
			LifetimeCount: count, AttemptRows: count, AttemptCount: attempts, WatermarkSeconds: seconds, WatermarkNanoseconds: nanos}
		if s.Key == op.Complete {
			s.ExpectedKeyID = "101112131415161718191a1b1c1d1e1f"
			s.KeyID = s.ExpectedKeyID
		}
		got, err := op.Classify(s)
		for _, value := range data {
			if value > byte(op.Unknown) {
				if err != op.ErrProtocol || got != "" {
					t.Fatal("invalid enum or partial classification")
				}
				return
			}
		}
		if err != nil {
			t.Fatal("valid enum rejected")
		}
		// A table of the only admissible phase prefixes is independent of the
		// implementation's branching. Every other phase requires recovery.
		phases := map[[4]byte]op.Classification{{0, 0, 0, 0}: op.InstalledEmpty, {1, 0, 0, 0}: op.KeyOnly, {1, 1, 0, 0}: op.RegisteredOnly, {1, 1, 1, 0}: op.CommittedUndelivered, {1, 1, 1, 1}: op.CompleteProfile}
		want, ok := phases[[4]byte(data)]
		if !ok || count > 4096 || attempts > 1<<24 || seconds < 0 || seconds > 253402300799 || nanos < 0 || nanos >= 1e9 || (data[1] == 1 && count == 0) || (data[1] != 1 && (count != 0 || attempts != 0 || seconds != 0 || nanos != 0)) {
			want = op.NeedsRecovery
		}
		if got != want {
			t.Fatal("phase or numeric bounds")
		}
		s.RetainedFailure = true
		if sticky, err := op.Classify(s); err != nil || sticky != op.NeedsRecovery {
			t.Fatal("retained failure cleared")
		}
		s.RetainedFailure = false
		s.CleanupConfirmed = false
		if sticky, err := op.Classify(s); err != nil || sticky != op.NeedsRecovery {
			t.Fatal("uncertain cleanup cleared")
		}
	})
}
