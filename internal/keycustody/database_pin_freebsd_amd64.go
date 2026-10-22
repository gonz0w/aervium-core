// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package keycustody

const databaseWorkerPath = "/usr/local/libexec/aervium-db-worker"

// Parent-only pin: the worker imports databaseworker, never keycustody, so this
// independently built artifact digest cannot create a self-hash cycle. Empty
// or changed pins refuse; no environment/runtime override is available.
const databaseWorkerSHA256 = "9ca2eb6ccd291125af2e816e53de8e8a649d9f36ca19cb254f41aeb164f58c5f"
