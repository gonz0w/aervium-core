// SPDX-License-Identifier: BSD-3-Clause
//go:build freebsd && amd64

package keycustody

const databaseWorkerPath = "/usr/local/libexec/aervium-db-worker"

// Parent-only pin: the worker imports databaseworker, never keycustody, so this
// independently built artifact digest cannot create a self-hash cycle. Empty
// or changed pins refuse; no environment/runtime override is available.
const databaseWorkerSHA256 = "0a7360787011ec4a06ca11eaeb1f2d26a1d008586862361fd2913e268b43e89e"
