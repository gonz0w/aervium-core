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
# The operator's independent selection, never read from the offered backup.
SELECTED = bytes.fromhex('e5d3cc614bcc89f2414e55163f74e549ff8d45039838793d4cc2c19588f7d816')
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


def matches_selection(frame, dump, selected_digest):
    return (len(frame) == 250 and hashlib.sha256(frame).digest() == selected_digest
            and matches_example(frame, dump))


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

    def test_same_source_still_requires_exact_snapshot_selection(self):
        self.assertTrue(matches_selection(self.frame, DUMP, SELECTED))
        self.assertFalse(matches_selection(self.frame, DUMP, None))
        self.assertFalse(matches_selection(self.frame, DUMP, SELECTED[:-1]))
        # Vary only the watermark, then only the dump at the original watermark.
        for seconds, dump in ((1799999999, DUMP), (1800000000, b'S' + DUMP[1:])):
            body = EXPECTED + PAYLOAD.pack(seconds, 123456789, len(dump), hashlib.sha256(dump).digest())
            other = body + tag(body)
            self.assertTrue(matches_example(other, dump))
            self.assertFalse(matches_selection(other, dump, SELECTED))
            self.assertTrue(matches_selection(other, dump, hashlib.sha256(other).digest()))

    def test_selection_cannot_replace_authentication_or_dump_verification(self):
        bad_tag = self.frame[:-1] + bytes([self.frame[-1] ^ 1])
        self.assertFalse(matches_selection(bad_tag, DUMP, hashlib.sha256(bad_tag).digest()))
        self.assertFalse(matches_selection(self.frame, b'S' + DUMP[1:], SELECTED))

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
