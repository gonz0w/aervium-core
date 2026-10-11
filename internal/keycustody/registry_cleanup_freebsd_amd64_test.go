// SPDX-License-Identifier: BSD-3-Clause
package keycustody

import (
	"fmt"
	"os"
	"reflect"
	"sync"
	"syscall"
	"testing"

	"github.com/gonz0w/aervium-core/internal/localidentity"
)

// Real EBADF failures, rather than a replacement closer, exercise both the
// os.File leaf owner and raw ancestor descriptors. No FD-allocating operation
// occurs between the injected failure and the first release attempt.
func breakIdentitySourceClose(t *testing.T, s *identitySourceState, chain, node int) int {
	t.Helper()
	c := &s.chains[chain]
	fd := c.nodes[node].fd
	var err error
	if c.file != nil && node == len(c.nodes)-1 {
		err = c.file.Close()
	} else {
		err = syscall.Close(fd)
	}
	if err != nil {
		t.Fatal("close fault fixture failed")
	}
	return fd
}

func requireIdentitySourcesReleased(t *testing.T, s *identitySourceState) {
	t.Helper()
	if s == nil || !s.closed || s.active || s.releaseErr != ErrIdentitySources {
		t.Fatal("failed release outcome lost")
	}
	for _, c := range s.chains {
		for _, node := range c.nodes {
			if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(node.fd), syscall.F_GETFD, 0); errno != syscall.EBADF {
				t.Fatal("failed release left another descriptor open")
			}
		}
	}
	if s.helper != [32]byte{} || !reflect.DeepEqual(s.inventory, localidentity.Inventory{}) {
		t.Fatal("failed release retained source results")
	}
}

func requireStickyIdentitySourceClose(t *testing.T, h *IdentitySources, reused int) {
	t.Helper()
	// Put an unrelated live descriptor at the exact failed slot. Repeated closes
	// must report the cached error without closing this new descriptor.
	fd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal("descriptor reuse fixture failed")
	}
	if fd != reused {
		if syscall.Dup2(fd, reused) != nil || syscall.Close(fd) != nil {
			t.Fatal("descriptor slot reuse fixture failed")
		}
	}
	defer func() {
		if syscall.Close(reused) != nil {
			t.Error("reused descriptor was closed by stale custody")
		}
	}()
	copied := *h
	var wg sync.WaitGroup
	for index := 0; index < 8; index++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if copied.Close() != ErrIdentitySources {
				t.Error("copied concurrent close forgot failure")
			}
		}()
	}
	wg.Wait()
	if h.Close() != ErrIdentitySources || h.Revalidate() != ErrIdentitySources {
		t.Fatal("terminal lifetime admitted success")
	}
	if inventory, err := h.Inventory(); inventory != nil || err != ErrIdentitySources {
		t.Fatal("terminal inventory admitted")
	}
	if digest, err := h.HelperSHA256(); digest != [32]byte{} || err != ErrIdentitySources {
		t.Fatal("terminal helper digest admitted")
	}
	var stat syscall.Stat_t
	if syscall.Fstat(reused, &stat) != nil || stat.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		t.Fatal("cached release touched reused descriptor")
	}
}

func TestNativeIdentitySourceTerminalCleanup(t *testing.T) {
	_, paths := registryFixture(t)
	probe, err := openIdentitySources(paths, nil)
	if err != nil {
		t.Fatal("source fixture admission failed")
	}
	var counts [5]int
	for index, chain := range probe.state.chains {
		counts[index] = len(chain.nodes)
	}
	if probe.Close() != nil {
		t.Fatal("clean probe release failed")
	}
	for chain, count := range counts {
		for node := 0; node < count; node++ {
			for _, operation := range []string{"close", "revalidate", "construction"} {
				t.Run(fmt.Sprintf("chain-%d/node-%d/%s", chain, node, operation), func(t *testing.T) {
					var state *identitySourceState
					var reused int
					if operation == "construction" {
						h, err := openIdentitySources(paths, func(s *identitySourceState, _ int, point string) {
							if point == "before-read" {
								state = s
								reused = breakIdentitySourceClose(t, s, chain, node)
								// The fault itself makes read/final validation fail.
							}
						})
						if h != nil || err != errIdentitySourceRelease || err.Error() != "identity source custody release unconfirmed" {
							t.Fatal("unpublished cleanup failure misclassified")
						}
					} else {
						h, err := openIdentitySources(paths, nil)
						if err != nil {
							t.Fatal("source fixture admission failed")
						}
						state = h.state
						reused = breakIdentitySourceClose(t, state, chain, node)
						if operation == "close" {
							if h.Close() != ErrIdentitySources {
								t.Fatal("first close failure lost")
							}
						} else if h.Revalidate() != ErrIdentitySources {
							t.Fatal("invalid source accepted")
						}
					}
					t.Cleanup(func() { forgetIdentityShutdownFixture(state) })
					requireIdentitySourcesReleased(t, state)
					requireStickyIdentitySourceClose(t, &IdentitySources{state: state}, reused)
				})
			}
		}
	}
}

func TestNativeIdentitySourcePartialCleanup(t *testing.T) {
	for index := 0; index < 5; index++ {
		t.Run(fmt.Sprintf("before-source-%d", index), func(t *testing.T) {
			_, paths := registryFixture(t)
			var state *identitySourceState
			var reused int
			h, err := openIdentitySources(paths, func(s *identitySourceState, which int, point string) {
				if which == index && point == "before-open" {
					state = s
					if os.Remove(paths[index]) != nil {
						t.Fatal("partial construction fixture failed")
					}
					if index == 0 {
						// No leaf has opened yet; the final acquired node is
						// an ancestor owned directly by the cleanup loop.
						reused = breakIdentitySourceClose(t, s, 0, len(s.chains[0].nodes)-1)
					} else {
						reused = breakIdentitySourceClose(t, s, index-1, len(s.chains[index-1].nodes)-1)
					}
				}
			})
			if h != nil || err != errIdentitySourceRelease {
				t.Fatal("partial construction cleanup failure lost")
			}
			t.Cleanup(func() { forgetIdentityShutdownFixture(state) })
			requireIdentitySourcesReleased(t, state)
			requireStickyIdentitySourceClose(t, &IdentitySources{state: state}, reused)
		})
	}
}

func TestNativeIdentitySourceAccessorCleanup(t *testing.T) {
	for _, operation := range []string{"inventory", "digest"} {
		t.Run(operation, func(t *testing.T) {
			_, paths := registryFixture(t)
			h, err := openIdentitySources(paths, nil)
			if err != nil {
				t.Fatal("source fixture admission failed")
			}
			reused := breakIdentitySourceClose(t, h.state, 0, len(h.state.chains[0].nodes)-1)
			if operation == "inventory" {
				if inventory, err := h.Inventory(); inventory != nil || err != ErrIdentitySources {
					t.Fatal("invalid inventory admitted")
				}
			} else if digest, err := h.HelperSHA256(); digest != [32]byte{} || err != ErrIdentitySources {
				t.Fatal("invalid helper digest admitted")
			}
			requireIdentitySourcesReleased(t, h.state)
			requireStickyIdentitySourceClose(t, h, reused)
		})
	}
}

func TestNativeIdentitySourceFailedCleanupCycles(t *testing.T) {
	_, paths := registryFixture(t)
	var original syscall.Rlimit
	if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &original) != nil {
		t.Fatal("FD limit unavailable")
	}
	bounded := original
	bounded.Cur = 64
	if syscall.Setrlimit(syscall.RLIMIT_NOFILE, &bounded) != nil {
		t.Fatal("FD limit fixture failed")
	}
	defer func() {
		if syscall.Setrlimit(syscall.RLIMIT_NOFILE, &original) != nil {
			t.Error("FD limit restoration failed")
		}
	}()
	for index := 0; index < 100; index++ {
		var state *identitySourceState
		h, err := openIdentitySources(paths, func(s *identitySourceState, _ int, point string) {
			if point == "before-read" {
				state = s
				breakIdentitySourceClose(t, s, index%5, len(s.chains[index%5].nodes)-1)
			}
		})
		if h != nil || err != errIdentitySourceRelease {
			t.Fatal("bounded failed cleanup admitted")
		}
		identityShutdownRoots.Lock()
		_, held := identityShutdownRoots.held[state]
		identityShutdownRoots.Unlock()
		if !held {
			t.Fatal("failed unpublished sources lost process root")
		}
		forgetIdentityShutdownFixture(state)
		requireIdentitySourcesReleased(t, state)
		if (&IdentitySources{state: state}).Close() != ErrIdentitySources {
			t.Fatal("bounded failed cleanup forgot failure")
		}
	}
}
