// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package databaseworker

import "net"

func databasePlatform() bool                                     { return false }
func inspectDatabasePeer(net.Conn, string, uint32, uint32) error { return errDatabaseAdmission }
