// SPDX-License-Identifier: BSD-3-Clause

// Command bootstrap-check checks detached development inputs. It never
// opens a configured target or looks up accounts on the host.
package main

import (
	"fmt"
	"io"
	"os"
	"syscall"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/localidentity"
	"github.com/gonz0w/aervium-core/internal/operatorprotocol"
)

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Environ(), os.Stdout, os.Stderr)) }

func run(args []string, in io.Reader, env []string, out, diag io.Writer) int {
	if len(args) != 0 && (len(args) != 2 || args[0] != "--inventory" || args[1] == "") {
		fmt.Fprintln(diag, "usage: bootstrap-check [--inventory DIR] < config.json")
		return 2
	}
	reject := func(message string) int { fmt.Fprintln(diag, message); return 1 }
	if durableconfig.CheckEnvironment(env) != nil {
		return reject("remove environment variables starting with PG")
	}
	data, err := io.ReadAll(io.LimitReader(in, durableconfig.MaxBytes+1))
	if err != nil {
		return reject("cannot read configuration")
	}
	config, err := durableconfig.Parse(data)
	if err != nil {
		return reject(durableconfig.Diagnose(data))
	}
	path, lock, err := config.ControlFiles()
	if err != nil || len(lock) > 1023 {
		return reject("shorten control_dir to fit the environment lock path")
	}
	if _, err := operatorprotocol.DecodeRequest([]string{string(operatorprotocol.Provision), "--config", path}, data, env); err != nil {
		return reject("check control_dir and profile_dir against the derived file path limits")
	}
	inventory := "skipped"
	if len(args) != 0 {
		i, err := readInventory(args[1])
		if err != nil {
			return reject("check the three public inventory fixtures and their syntax")
		}
		if _, err := i.Plan(config); err != nil {
			return reject("check configured owner IDs, aliases and group memberships")
		}
		inventory = "passed"
	}
	fmt.Fprintln(out, "offline config=passed targets=8 provision_request=passed inventory="+inventory)
	return 0
}

// Only fixed example leaves in an explicitly supplied, trusted directory.
// The inventory reader independently bounds each stream.
func readInventory(dir string) (*localidentity.Inventory, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, localidentity.ErrIdentity
	}
	defer root.Close()
	var files [3]*os.File
	for i, name := range [...]string{"passwd.example", "group.example", "nsswitch.conf.example"} {
		info, err := root.Lstat(name)
		if err != nil || !info.Mode().IsRegular() || info.Size() > localidentity.MaxBytes {
			return nil, localidentity.ErrIdentity
		}
		file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
		if err != nil {
			return nil, localidentity.ErrIdentity
		}
		defer file.Close()
		opened, err := file.Stat()
		if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
			return nil, localidentity.ErrIdentity
		}
		files[i] = file
	}
	return localidentity.Read(files[0], files[1], files[2])
}
