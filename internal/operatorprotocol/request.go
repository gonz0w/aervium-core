// SPDX-License-Identifier: BSD-3-Clause
// Package operatorprotocol implements the M2 operator byte/metadata contract.
// No result establishes native custody, SQL commit, cleanup or write authority.
package operatorprotocol

import (
	"errors"
	"github.com/gonz0w/aervium-core/internal/durableconfig"
)

var ErrProtocol = errors.New("invalid operator protocol")

type Action string

const (
	Install   Action = "install"
	Provision Action = "provision"
	Start     Action = "start"
	Status    Action = "status"
)

type Request struct {
	action Action
	config *durableconfig.Config
}

func (Request) String() string     { return "[operator request redacted]" }
func (r Request) GoString() string { return r.String() }

// DecodeRequest reads supplied bytes only. It never opens the selected path,
// reads process environment or constructs a root/runtime owner or DB connection.
func DecodeRequest(args []string, config []byte, environment []string) (*Request, error) {
	if len(args) != 3 || args[1] != "--config" || len(args[2]) > 1023 {
		return nil, ErrProtocol
	}
	action := Action(args[0])
	if action != Install && action != Provision && action != Start && action != Status {
		return nil, ErrProtocol
	}
	if durableconfig.CheckEnvironment(environment) != nil {
		return nil, ErrProtocol
	}
	c, err := durableconfig.Parse(config)
	if err != nil {
		return nil, ErrProtocol
	}
	path, _, err := c.ControlFiles()
	if err != nil || path != args[2] {
		return nil, ErrProtocol
	}
	v, err := c.Values()
	if err != nil || (action == Provision && len(v.Paths.ProfileDir+"/bootstrap-v1.json") > 1023) {
		return nil, ErrProtocol
	}
	return &Request{action: action, config: c}, nil
}
func (r *Request) Action() Action {
	if r == nil || r.config == nil {
		return ""
	}
	return r.action
}
func (r *Request) Config() (*durableconfig.Config, error) {
	if r == nil || r.config == nil || r.Action() == "" {
		return nil, ErrProtocol
	}
	copyConfig := *r.config
	return &copyConfig, nil
}
