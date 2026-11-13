// SPDX-License-Identifier: BSD-3-Clause
//go:build !freebsd || !amd64

package installerbinding

func fixedNativeSourceOps() nativeSourceOps { return nativeSourceOps{} }
