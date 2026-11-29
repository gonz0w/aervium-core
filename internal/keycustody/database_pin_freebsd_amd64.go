// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package keycustody

const databaseWorkerPath = "/usr/local/libexec/aervium-db-worker"

// Parent-only pin: the worker imports databaseworker, never keycustody, so this
// independently built artifact digest cannot create a self-hash cycle. Empty
// or changed pins refuse; no environment/runtime override is available.
const databaseWorkerSHA256 = "3fc39adf4e38e51e1ae37f83da3b3cdccb3719348b0cc7293fd4ad9ba8f2835f"
