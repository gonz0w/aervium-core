// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"context"
	"testing"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
)

func fixtureOwnerConfig(t *testing.T) *durableconfig.Config {
	t.Helper()
	c, err := durableconfig.Parse([]byte(fixtureConfig))
	if err != nil {
		t.Fatal("owner fixture config rejected")
	}
	return c
}
func TestIdentityOwnerInvalid(t *testing.T) {
	c := fixtureOwnerConfig(t)
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, ctx := range []context.Context{nil, canceled} {
		for _, create := range []func(context.Context, *durableconfig.Config) (*identityOwner, error){newWriterIdentityOwner, newMigratorIdentityOwner} {
			if o, err := create(ctx, c); o != nil || err != errIdentityOwner {
				t.Fatal("invalid caller lifetime admitted")
			}
		}
	}
	if o, err := newWriterIdentityOwner(context.Background(), nil); o != nil || err != errIdentityOwner {
		t.Fatal("invalid config admitted")
	}
	if o, err := admitIdentityOwner(context.Background(), c, 0, nil); o != nil || err != errIdentityOwner {
		t.Fatal("invalid private role admitted")
	}
	for _, o := range []*identityOwner{nil, {}} {
		if o.revalidate() != errIdentityOwner || o.close() != errIdentityOwner {
			t.Fatal("nil/zero owner admitted")
		}
	}
}
