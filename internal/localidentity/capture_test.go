// SPDX-License-Identifier: BSD-3-Clause
package localidentity

import (
	"errors"
	"reflect"
	"slices"
	"testing"
)

func TestCaptureStable(t *testing.T) {
	base := Credentials{101, 101, 101, 201, 201, 201, []uint32{301, 302}, false}
	n := 0
	c, err := captureStable(func() (Credentials, error) {
		n++
		b := base
		if n == 2 {
			b.Groups = []uint32{302, 201, 301, 301}
		}
		return b, nil
	})
	if err != nil || n != 2 || !slices.Equal(c.Groups, []uint32{201, 301, 302}) {
		t.Fatal("stable normalized capture rejected")
	}
	c.Groups[0] = 900
	if !slices.Equal(base.Groups, []uint32{301, 302}) {
		t.Fatal("capture aliases supplied buffer")
	}
	for _, mutate := range []struct {
		name   string
		change func(*Credentials)
	}{
		{"real-uid", func(c *Credentials) { c.RealUID++ }}, {"effective-uid", func(c *Credentials) { c.EffectiveUID++ }}, {"saved-uid", func(c *Credentials) { c.SavedUID++ }},
		{"real-gid", func(c *Credentials) { c.RealGID++ }}, {"effective-gid", func(c *Credentials) { c.EffectiveGID++ }}, {"saved-gid", func(c *Credentials) { c.SavedGID++ }},
		{"taint", func(c *Credentials) { c.Tainted = true }}, {"group-change", func(c *Credentials) { c.Groups = []uint32{301, 303} }}, {"group-missing", func(c *Credentials) { c.Groups = nil }},
	} {
		t.Run(mutate.name, func(t *testing.T) {
			calls := 0
			c, e := captureStable(func() (Credentials, error) {
				calls++
				b := base
				if calls == 2 {
					mutate.change(&b)
				}
				return b, nil
			})
			if e != ErrCapture || !reflect.DeepEqual(c, Credentials{}) || calls != 2 {
				t.Fatal("changed observation admitted or retried")
			}
		})
	}
	for _, which := range []int{1, 2} {
		calls := 0
		c, e := captureStable(func() (Credentials, error) {
			calls++
			if calls == which {
				return base, errors.New("private raw failure")
			}
			return base, nil
		})
		if e != ErrCapture || !reflect.DeepEqual(c, Credentials{}) || calls != which {
			t.Fatal("failed observation disclosed or retried")
		}
	}
}

func TestCaptureBounds(t *testing.T) {
	for index := 0; index < 7; index++ {
		for _, which := range []int{1, 2} {
			calls := 0
			c, e := captureStable(func() (Credentials, error) {
				calls++
				b := Credentials{}
				if calls == which {
					switch index {
					case 0:
						b.RealUID = maxID + 1
					case 1:
						b.EffectiveUID = maxID + 1
					case 2:
						b.SavedUID = maxID + 1
					case 3:
						b.RealGID = maxID + 1
					case 4:
						b.EffectiveGID = maxID + 1
					case 5:
						b.SavedGID = maxID + 1
					case 6:
						b.Groups = []uint32{maxID + 1}
					}
				}
				return b, nil
			})
			if e != ErrCapture || !reflect.DeepEqual(c, Credentials{}) || calls != which {
				t.Fatal("out-of-range capture admitted or retried")
			}
		}
	}
	for _, size := range []int{MaxLines, MaxLines + 1} {
		b := Credentials{Groups: make([]uint32, size)}
		c, e := captureStable(func() (Credentials, error) { return b, nil })
		if size == MaxLines {
			if e != nil || !slices.Equal(c.Groups, []uint32{0}) {
				t.Fatal("bounded root metadata rejected")
			}
		} else if e != ErrCapture || !reflect.DeepEqual(c, Credentials{}) {
			t.Fatal("excessive membership admitted")
		}
	}
	b := Credentials{maxID, maxID, maxID, maxID, maxID, maxID, []uint32{maxID}, true}
	c, e := captureStable(func() (Credentials, error) { return b, nil })
	if e != nil || !reflect.DeepEqual(b, c) {
		t.Fatal("range maximum or taint metadata lost")
	}
}
