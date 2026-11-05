// SPDX-License-Identifier: BSD-3-Clause
package main

import (
	"strings"
	"testing"
)

const configFixture = `{"origin":"https://console.example.test:8443","sts_origin":"https://sts.example.test","account":"123456789012","environment":"Development","listen":"127.0.0.1:8443","ca_file":"/operator/ca.crt","certificate_file":"/operator/console.crt","key_file":"/operator/console.key"}`

func TestConfigurationBoundary(t *testing.T) {
	if _, err := decode([]byte(configFixture)); err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{configFixture + "{}", strings.Replace(configFixture, `"account":`, `"account":"999999999999","account":`, 1), strings.Replace(configFixture, `"account":`, `"unknown":`, 1), strings.Replace(configFixture, `"listen":"127.0.0.1:8443"`, `"listen":"localhost:8443"`, 1), strings.Replace(configFixture, `"listen":"127.0.0.1:8443"`, `"listen":"127.0.0.1:443"`, 1), strings.Replace(configFixture, `"listen":"127.0.0.1:8443"`, `"listen":"127.0.0.1:65536"`, 1), strings.Replace(configFixture, `"environment":"Development"`, `"environment":{"nested":"value"}`, 1), strings.Repeat("x", (16<<10)+1)} {
		if _, err := decode([]byte(raw)); err == nil {
			t.Fatal("invalid configuration accepted")
		}
	}
}

func TestOptionalIAMConfiguration(t *testing.T) {
	add := func(value string) string {
		return strings.TrimSuffix(configFixture, "}") + `,"iam_origin":` + value + `}`
	}
	cfg, err := decode([]byte(add(`"https://iam.example.test"`)))
	if err != nil || cfg.IAMOrigin != "https://iam.example.test" {
		t.Fatal("optional IAM target rejected")
	}
	for _, value := range []string{`null`, `""`, `false`, `12`, `{}`, `[]`} {
		if _, err := decode([]byte(add(value))); err == nil {
			t.Fatal("invalid optional IAM type/value accepted")
		}
	}
	duplicate := strings.TrimSuffix(add(`"https://iam.example.test"`), "}") + `,"iam_origin":"https://other.example.test"}`
	if _, err := decode([]byte(duplicate)); err == nil {
		t.Fatal("duplicate IAM target accepted")
	}
}
