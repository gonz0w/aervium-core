// SPDX-License-Identifier: BSD-3-Clause
// This standalone testdata module signs fixed public fixtures offline only.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/signer/v4"
)

type vector struct {
	Name           string `json:"name"`
	URL            string `json:"url"`
	CanonicalQuery string `json:"canonical_query"`
	Scope          string `json:"scope"`
	SignedHeaders  string `json:"signed_headers"`
	Signature      string `json:"signature_hex"`
}

func main() {
	if err := generate(); err != nil {
		fmt.Fprintln(os.Stderr, "Offline query-order vector generation failed.")
		os.Exit(1)
	}
}

func generate() error {
	const date = "2026-10-01T12:00:00Z"
	when, err := time.Parse(time.RFC3339, date)
	if err != nil {
		return err
	}
	items := []vector{
		{Name: "normal", URL: "https://sts.bsdcloud.test:9444/?Version=2011-06-15&Action=GetCallerIdentity"},
		{Name: "prefix", URL: "https://sts.bsdcloud.test:9444/?Version=2011-06-15&Action-Trace=public-fixture&Action=GetCallerIdentity"},
		{Name: "duplicate-values", URL: "https://sts.bsdcloud.test:9444/?Version=2011-06-15&Action-Trace=z&Action=GetCallerIdentity&Action-Trace=a&Action-Trace=a"},
	}
	hash := sha256.Sum256(nil)
	for i := range items {
		r, err := http.NewRequest(http.MethodGet, items[i].URL, nil)
		if err != nil {
			return err
		}
		// Same public fixture identity as sdk-vectors.json; never a real account.
		credentials := aws.Credentials{AccessKeyID: "TESTKEY00000000000001", SecretAccessKey: "synthetic-fixture-secret"}
		if err := v4.NewSigner().SignHTTP(context.Background(), credentials, r, hex.EncodeToString(hash[:]), "sts", "us-east-1", when); err != nil {
			return err
		}
		auth := strings.TrimPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 ")
		fields := strings.Split(auth, ", ")
		if len(fields) != 3 {
			return fmt.Errorf("unexpected signer result")
		}
		_, scope, ok := strings.Cut(strings.TrimPrefix(fields[0], "Credential="), "/")
		if !ok {
			return fmt.Errorf("unexpected signer scope")
		}
		items[i].CanonicalQuery = r.URL.RawQuery
		items[i].Scope = scope
		items[i].SignedHeaders = strings.TrimPrefix(fields[1], "SignedHeaders=")
		items[i].Signature = strings.TrimPrefix(fields[2], "Signature=")
	}
	result := struct {
		SDKModule         string   `json:"sdk_module"`
		SignerModule      string   `json:"signer_module"`
		Date              string   `json:"date"`
		CredentialFixture string   `json:"credential_fixture"`
		Vectors           []vector `json:"vectors"`
	}{"github.com/aws/aws-sdk-go-v2@v1.47.1", "github.com/aws/smithy-go@v1.28.1", date, "sdk-vectors.json", items}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(result)
}
