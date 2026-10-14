// SPDX-License-Identifier: BSD-3-Clause
package catalogprocess

import "encoding/binary"

// Fixed source profile from the reviewed FreeBSD/amd64 snapshot, NOT a measured
// or admitted kernel ABI. Keep this decoder independent of host cmsghdr layout.
const (
	packetAncillaryBytes = 512
	packetCmsgHeader     = 16 // 12 native header bytes, aligned to eight
	packetSocketLevel    = 0xffff
	packetRights         = 1
	packetCredentials    = 8
	packetEOR            = 8
	packetTrunc          = 16
	packetControlTrunc   = 32
	packetRightsLimit    = (packetAncillaryBytes - packetCmsgHeader) / 4
)

type ancillaryReceipt struct {
	identity           bridgeIdentity
	rights             [packetRightsLimit]int
	rightsCount        int
	invalid, uncertain bool
}

func (ancillaryReceipt) String() string     { return "[packet ancillary redacted]" }
func (r ancillaryReceipt) GoString() string { return r.String() }

// Decode every structurally identifiable rights record, even after an earlier
// credential/unknown-record failure. Do not interpret malformed header bytes as
// descriptor numbers. Unaccountable tails/truncation require retained teardown.
func packetAncillary(b []byte, flags int) ancillaryReceipt {
	r := ancillaryReceipt{}
	if len(b) > packetAncillaryBytes {
		r.invalid, r.uncertain = true, true
		return r
	}
	if flags&packetControlTrunc != 0 {
		r.invalid, r.uncertain = true, true
	}
	credentials := 0
	for len(b) != 0 {
		if len(b) < packetCmsgHeader {
			r.invalid, r.uncertain = true, true
			break
		}
		n := int(binary.LittleEndian.Uint32(b[:4]))
		if n < packetCmsgHeader || n > len(b) {
			r.invalid, r.uncertain = true, true
			break
		}
		level := binary.LittleEndian.Uint32(b[4:8])
		kind := binary.LittleEndian.Uint32(b[8:12])
		data := b[packetCmsgHeader:n]
		// These padding bytes are zero in the proposed profile; native receipt
		// must establish that rather than silently broaden the allowlist.
		for _, v := range b[12:packetCmsgHeader] {
			if v != 0 {
				r.invalid = true
			}
		}
		switch {
		case level == packetSocketLevel && kind == packetRights:
			r.invalid = true // fd passing is NEVER an admitted message
			if len(data) == 0 || len(data)%4 != 0 {
				r.uncertain = true
			}
			for len(data) >= 4 {
				rawFD := binary.LittleEndian.Uint32(data[:4])
				fd := int(rawFD)
				data = data[4:]
				if rawFD > 2147483647 || r.rightsCount == len(r.rights) {
					r.uncertain = true
					continue
				}
				duplicate := false
				for _, old := range r.rights[:r.rightsCount] {
					if old == fd {
						duplicate = true
					}
				}
				if duplicate {
					r.uncertain = true
					continue
				}
				r.rights[r.rightsCount] = fd
				r.rightsCount++
			}
		case level == packetSocketLevel && kind == packetCredentials:
			credentials++
			identity, e := credentialBody(data)
			if e != nil || credentials != 1 {
				r.invalid = true
			} else {
				r.identity = identity
			}
		default:
			r.invalid = true
		}
		aligned := (n + 7) & ^7
		if aligned > len(b) {
			// The final native cmsg may omit trailing alignment padding.
			if n != len(b) {
				r.invalid, r.uncertain = true, true
			}
			break
		}
		for _, v := range b[n:aligned] {
			if v != 0 {
				r.invalid = true
			}
		}
		b = b[aligned:]
	}
	if credentials != 1 {
		r.invalid = true
	}
	return r
}

// Caller reserves the fixed receipt before invoking recvmsg. Real native receive
// requests atomic CLOEXEC; explicit verification/close still run on every rights
// record. All recorded descriptors are visited after any error, exactly once.
func (r *ancillaryReceipt) discard(mark func(int) error, closeFD func(int) error) {
	for _, fd := range r.rights[:r.rightsCount] {
		if mark(fd) != nil {
			r.uncertain = true
		}
		if closeFD(fd) != nil {
			r.uncertain = true
		}
	}
}

const packetCloexec = 262144

// A would-block syscall may return -1, which is not packet progress. Positive
// payload/control progress must never be discarded for a poll retry.
func packetPollComplete(n, ancillary int, wouldBlock bool) bool {
	return n > 0 || ancillary != 0 || n < -1 || !wouldBlock
}

// The pinned FreeBSD recvmsg/soreceive path preserves the requested input flag
// in msg_flags. Strip ONLY that known hint; preserve every other unknown bit for
// endpoint rejection. Missing hint on a successful call rejects this profile.
func packetReceivedFlags(flags int, failed bool) (int, error) {
	if !failed && flags&packetCloexec == 0 {
		return flags, errClient
	}
	return flags &^ packetCloexec, nil
}
