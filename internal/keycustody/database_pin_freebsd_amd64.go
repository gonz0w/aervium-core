// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package keycustody

const databaseWorkerPath = "/usr/local/libexec/aervium-db-worker"

// Parent-only pin: the worker imports databaseworker, never keycustody, so this
// independently built artifact digest cannot create a self-hash cycle. Empty
// or changed pins refuse; no environment/runtime override is available.
const databaseWorkerSHA256 = "5524c84d5188a0c19c4529d8f9b58f110ca9a33f935c8ff42a451c17e3177acd"
