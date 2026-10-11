// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"strings"
	"testing"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/localidentity"
)

// Private synthetic rows exercise the relocated process engine through the
// production parser and immutable plan; no parser/lookup policy is duplicated.
const fixturePasswd = "root:*:0:0:Root:/root:/bin/sh\ntoor:*:0:0:Alias:/root:\nwriter_test:*:101:201:Writer:/var/empty:/usr/sbin/nologin\nmigrator_test:*:102:202:Migrator:/var/empty:/usr/sbin/nologin\npostgres_test:*:103:203:Postgres:/var/empty:/usr/sbin/nologin\nunrelated:*:900:901:Other:/var/empty:/usr/sbin/nologin\n"
const fixtureGroups = "wheel:*:0:root\nwriter_group:*:201:\nmigrator_group:*:202:\npostgres_group:*:203:\noperators:*:301:writer_test,migrator_test\nsockets:*:302:writer_test,migrator_test,postgres_test\nother:*:901:\n"
const fixtureNSS = "# Synthetic local fixture\npasswd: files\ngroup: files\nhosts: files dns\n"
const fixtureConfig = `{"format":"aervium-durable-config","version":1,"account_id":"000000000001","owners":{"writer_uid":101,"migrator_uid":102,"postgres_uid":103,"operator_gid":301,"socket_gid":302},"database":{"name":"test_db","socket_dir":"/socket","port":5432,"data_dir":"/data"},"paths":{"control_dir":"/control","state_dir":"/state","key_file":"/keys/key-v1.json","backup_dir":"/backup","export_dir":"/export","profile_dir":"/profile"},"listen":{"iam_port":8443,"sts_port":8444}}`

func helperConfig(t testing.TB) *durableconfig.Config {
	t.Helper()
	c, err := durableconfig.Parse([]byte(fixtureConfig))
	if err != nil {
		t.Fatal("invalid synthetic config")
	}
	return c
}

func fixturePlan(t testing.TB) *localidentity.Plan {
	t.Helper()
	i, err := localidentity.Parse([]byte(fixturePasswd), []byte(fixtureGroups), []byte(fixtureNSS))
	if err != nil {
		t.Fatal("invalid synthetic inventory")
	}
	p, err := i.Plan(helperConfig(t))
	if err != nil {
		t.Fatal("invalid synthetic policy")
	}
	return p
}

func fixtureObservations() localidentity.Observations {
	u := strings.Split(strings.TrimSuffix(fixturePasswd, "\n"), "\n")
	g := strings.Split(strings.TrimSuffix(fixtureGroups, "\n"), "\n")
	for j := range g {
		g[j] = strings.TrimSuffix(g[j], ":")
	}
	o := localidentity.Observations{Passwd: []byte(fixturePasswd), Group: []byte(strings.Join(g, "\n") + "\n")}
	for j := range o.Accounts {
		o.Accounts[j] = []byte(u[2+j/2] + "\n")
	}
	for j := range o.Groups {
		o.Groups[j] = []byte(g[1+j/2] + "\n")
	}
	return o
}

func observation(o localidentity.Observations, index int) []byte {
	switch {
	case index == 0:
		return o.Passwd
	case index == 1:
		return o.Group
	case index < 8:
		return o.Accounts[index-2]
	default:
		return o.Groups[index-8]
	}
}
