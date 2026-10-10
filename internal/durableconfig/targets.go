// SPDX-License-Identifier: BSD-3-Clause
package durableconfig

import "strings"

// Target is an explicitly retrieved spelling, not an inspected descriptor.
type Target struct {
	Kind string
	Path string
}

func (Target) String() string     { return "[deployment target redacted]" }
func (t Target) GoString() string { return t.String() }

// Targets returns the eight disjoint directory anchors in contract order.
// Whole-component comparisons detect only lexical equality/ancestry. Native
// inode, mount, symlink and edge checks remain mandatory before any action.
func (c *Config) Targets() ([8]Target, error) {
	if c == nil || !c.valid {
		return [8]Target{}, ErrConfig
	}
	v := c.values
	keyParent := v.Paths.KeyFile[:strings.LastIndexByte(v.Paths.KeyFile, '/')]
	if keyParent == "" { // A root key parent overlaps every other anchor.
		return [8]Target{}, ErrConfig
	}
	targets := [8]Target{
		{"control", v.Paths.ControlDir}, {"state", v.Paths.StateDir}, {"key", keyParent},
		{"database-data", v.Database.DataDir}, {"socket", v.Database.SocketDir},
		{"backup", v.Paths.BackupDir}, {"export", v.Paths.ExportDir}, {"profile", v.Paths.ProfileDir},
	}
	for i := range targets {
		for j := i + 1; j < len(targets); j++ {
			a, b := targets[i].Path, targets[j].Path
			if a == b || strings.HasPrefix(a, b+"/") || strings.HasPrefix(b, a+"/") {
				return [8]Target{}, ErrConfig
			}
		}
	}
	return targets, nil
}

// ControlFiles derives fixed filenames only; existence, full native path limits,
// custody and lock acquisition are not established by string concatenation.
func (c *Config) ControlFiles() (config, lock string, err error) {
	if c == nil || !c.valid {
		return "", "", ErrConfig
	}
	return c.values.Paths.ControlDir + "/config-v1.json", c.values.Paths.ControlDir + "/environment.lock", nil
}
