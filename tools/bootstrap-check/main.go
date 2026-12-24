// SPDX-License-Identifier: BSD-3-Clause

// Command bootstrap-check checks detached development inputs. It never
// opens a configured target or looks up accounts on the host.
package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/gonz0w/aervium-core/internal/durableconfig"
	"github.com/gonz0w/aervium-core/internal/localidentity"
	"github.com/gonz0w/aervium-core/internal/operatorprotocol"
)

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Environ(), os.Stdout, os.Stderr)) }

func run(args []string, in io.Reader, env []string, out, diag io.Writer) int {
	var inventoryDir, targetFile, observationFile string
options:
	for len(args) >= 2 && args[1] != "" && !strings.HasPrefix(args[1], "--") {
		switch {
		case args[0] == "--inventory" && inventoryDir == "":
			inventoryDir = args[1]
		case args[0] == "--restore-target" && targetFile == "" && observationFile == "":
			targetFile = args[1]
		case args[0] == "--observe" && observationFile == "" && targetFile == "":
			observationFile = args[1]
		default:
			break options
		}

		args = args[2:]
	}
	if len(args) != 0 {
		fmt.Fprintln(diag, "usage: bootstrap-check [--inventory DIR] [--restore-target FILE | --observe FILE] < config.json")
		return 2
	}
	reject := func(message string) int { fmt.Fprintln(diag, message); return 1 }
	if durableconfig.CheckEnvironment(env) != nil {
		return reject("remove environment variables starting with PG")
	}
	source, msg := checkConfig(in, env)
	if msg != "" {
		return reject(msg)
	}
	inventory := "skipped"
	var accounts *localidentity.Inventory
	if inventoryDir != "" {
		i, err := readInventory(inventoryDir)
		if err != nil {
			return reject("check the three public inventory fixtures and their syntax")
		}
		accounts = i
		if _, err := accounts.Plan(source); err != nil {
			return reject(ownerError)
		}
		inventory = "passed"
	}
	result := "offline config=passed targets=8 provision_request=passed inventory=" + inventory
	if observationFile != "" {
		state, err := observe(source, observationFile)
		if err != nil {
			return reject("check the detached provisioning observation")
		}
		if state != operatorprotocol.CompleteProfile && state != operatorprotocol.InstalledEmpty {
			return reject("offline observation=" + string(state))
		}
		result += " observation=" + string(state)
	}
	if targetFile != "" {
		if msg := checkTarget(source, targetFile, env, accounts); msg != "" {
			return reject("restore target " + msg)
		}
		result += " restore_account=matched lexical_pairs=64"
	}
	fmt.Fprintln(out, result)
	return 0
}

const ownerError = "check configured owner IDs, aliases and group memberships"

func checkConfig(in io.Reader, env []string) (*durableconfig.Config, string) {
	data, err := io.ReadAll(io.LimitReader(in, durableconfig.MaxBytes+1))
	if err != nil {
		return nil, "cannot read configuration"
	}
	config, err := durableconfig.Parse(data)
	if err != nil {
		return nil, durableconfig.Diagnose(data)
	}
	path, lock, err := config.ControlFiles()
	if err != nil || len(lock) > 1023 {
		return nil, "shorten control_dir to fit the environment lock path"
	}
	if _, err := operatorprotocol.DecodeRequest([]string{string(operatorprotocol.Provision), "--config", path}, data, env); err != nil {
		return nil, "check control_dir and profile_dir against the derived file path limits"
	}
	return config, ""
}

func openDetached(path string, limit int64) (*os.File, error) {
	dir, name := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return openFixture(root, name, limit)
}

func checkTarget(source *durableconfig.Config, path string, env []string, accounts *localidentity.Inventory) string {
	const unavailable = "requires a readable regular configuration file of at most 16384 bytes"
	file, err := openDetached(path, durableconfig.MaxBytes)
	if err != nil {
		return unavailable
	}
	defer file.Close()
	target, msg := checkConfig(file, env)
	if msg != "" {
		return msg
	}
	if accounts != nil {
		if _, err := accounts.Plan(target); err != nil {
			return ownerError
		}
	}
	a, errA := source.Values()
	b, errB := target.Values()
	if errA != nil || errB != nil || a.AccountID != b.AccountID {
		return "account_id must match the source"
	}
	from, errA := source.Targets()
	to, errB := target.Targets()
	if errA != nil || errB != nil {
		return "requires valid directory anchors"
	}
	for _, src := range from {
		for _, dst := range to {
			if src.Overlaps(dst) {
				return dst.Kind + " overlaps source " + src.Kind
			}
		}
	}
	return ""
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
		file, err := openFixture(root, name, localidentity.MaxBytes)
		if err != nil {
			return nil, err
		}
		defer file.Close()
		files[i] = file
	}
	return localidentity.Read(files[0], files[1], files[2])
}

func openFixture(root *os.Root, name string, maxBytes int64) (*os.File, error) {
	info, err := root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxBytes {
		return nil, os.ErrInvalid
	}
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(info, opened) {
		file.Close()
		return nil, os.ErrInvalid
	}
	return file, nil
}
