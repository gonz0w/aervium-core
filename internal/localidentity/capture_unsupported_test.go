// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package localidentity

import (
	"reflect"
	"testing"
)

func TestUnsupportedCredentialCapture(t *testing.T) {
	c, err := CaptureCredentials()
	if err != ErrCaptureUnsupported || !reflect.DeepEqual(c, Credentials{}) {
		t.Fatal("unsupported capture returned credentials")
	}
}
