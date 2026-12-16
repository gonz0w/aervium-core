# SPDX-License-Identifier: BSD-3-Clause
"""Independent check of the M2 proposal's public example. No product reader or I/O on backups."""
import hashlib
import hmac
import json
from pathlib import Path
import struct
import unittest

DOCS = Path(__file__).resolve().parents[2] / 'docs/milestones/M2-bootstrap-control-plane'
HEADER = struct.Struct('>8sH16s12s16s20s14H32s32s')
PAYLOAD = struct.Struct('>QIQ32s')
DUMP = b'synthetic dump v1\n'
ENVIRONMENT = bytes(range(16, 32))
ACCOUNT = b'000000000001'
KEY_ID = bytes(range(48, 64))
PATTERN = bytes(range(32))
INVENTORY = hashlib.sha256((DOCS / 'schema-source-inventory-v1.json').read_bytes()).digest()
EXPECTED = HEADER.pack(b'AERVBKP\x00', 1, ENVIRONMENT, ACCOUNT, KEY_ID, bytes(range(64, 84)),
                       *([1] * 14), INVENTORY, hashlib.sha256(b'synthetic build profile v1\n').digest())


def tag(body, pattern=PATTERN):
    # HKDF-SHA-256 with a single 32-byte output block, independently of Go's crypto/hkdf.
    extracted = hmac.digest(ENVIRONMENT, pattern, 'sha256')
    info = b'aervium/backup-manifest/v1\x00' + ACCOUNT + KEY_ID
    derived = hmac.digest(extracted, info + b'\x01', 'sha256')
    return hmac.digest(derived, body, 'sha256')


def matches_example(frame, dump, pattern=PATTERN):
    """Use only the fixed synthetic source context as the expected input."""
    if len(frame) != 250 or frame[:HEADER.size] != EXPECTED:
        return False
    body, supplied = frame[:-32], frame[-32:]
    if not hmac.compare_digest(tag(body, pattern), supplied):
        return False
    seconds, nanos, length, digest = PAYLOAD.unpack_from(body, HEADER.size)
    return (seconds <= 253402300799 and nanos < 1_000_000_000
            and 0 < length == len(dump) and digest == hashlib.sha256(dump).digest())


class BackupManifestVectorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        vector = json.loads((DOCS / 'backup-manifest-vectors-v1.json').read_text())
        cls.body = bytes.fromhex(vector['body_hex'])
        cls.mac = bytes.fromhex(vector['tag_hex'])
        cls.frame = cls.body + cls.mac

    def test_go_example_matches_independent_encoding(self):
        self.assertEqual((HEADER.size, PAYLOAD.size), (166, 52))
        tail = PAYLOAD.pack(1800000000, 123456789, len(DUMP), hashlib.sha256(DUMP).digest())
        self.assertEqual(self.body, EXPECTED + tail)
        self.assertEqual(self.mac, tag(self.body))
        self.assertTrue(matches_example(self.frame, DUMP))

    def test_every_byte_is_bound_and_framing_is_exact(self):
        for offset in range(len(self.frame)):
            changed = bytearray(self.frame)
            changed[offset] ^= 1
            self.assertFalse(matches_example(changed, DUMP), offset)
            self.assertFalse(matches_example(self.frame[:offset], DUMP), offset)
        self.assertFalse(matches_example(self.frame + b'\x00', DUMP))
        self.assertFalse(matches_example(self.frame, DUMP, PATTERN[::-1]))

    def test_matching_tag_cannot_override_expected_provenance(self):
        for offset in range(HEADER.size):
            body = bytearray(self.body)
            body[offset] ^= 1
            self.assertFalse(matches_example(body + tag(body), DUMP), offset)

    def test_dump_and_checksum_substitution(self):
        changed = b'S' + DUMP[1:]
        self.assertFalse(matches_example(self.frame, changed))
        self.assertFalse(matches_example(self.body[:-32] + hashlib.sha256(changed).digest()
                                         + self.mac, changed))
        for dump in (b'', DUMP[:-1], DUMP + b'\x00'):
            self.assertFalse(matches_example(self.frame, dump))
        empty = EXPECTED + PAYLOAD.pack(0, 0, 0, hashlib.sha256(b'').digest())
        self.assertFalse(matches_example(empty + tag(empty), b''))

    def test_exact_decision_floor_bounds(self):
        for sec, ns, accepted in ((0, 0, True), (253402300799, 999999999, True),
                                  (253402300800, 0, False), (0, 1000000000, False)):
            body = EXPECTED + PAYLOAD.pack(sec, ns, len(DUMP), hashlib.sha256(DUMP).digest())
            self.assertEqual(matches_example(body + tag(body), DUMP), accepted)
