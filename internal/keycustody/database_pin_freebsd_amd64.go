// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package keycustody

const databaseWorkerPath = "/usr/local/libexec/aervium-db-worker"

// Parent-only pin: the worker imports databaseworker, never keycustody, so this
// independently built artifact digest cannot create a self-hash cycle. Empty
// or changed pins refuse; no environment/runtime override is available.
const databaseWorkerSHA256 = "a36fa5f56222d509f69e10a07e352f96f4b60d209aa05631e54df9fca56f933d"
