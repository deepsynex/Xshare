#!/usr/bin/env python3
"""Unit tests verifying XSP v1.0 binary framing, security guards, and test vectors."""

from __future__ import annotations

import hashlib
import json
import re
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "shared" / "test-vectors"))
import generate_vectors  # noqa: E402

WINDOWS_RESERVED = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}


def validate_safe_relative_path(rel_path: str) -> list[str]:
    if not rel_path or len(rel_path.encode("utf-8")) > 1024:
        raise ValueError("Invalid path length")
    if "\x00" in rel_path or any(ord(c) < 0x20 for c in rel_path):
        raise ValueError("Control character in path")
    if rel_path.startswith(("/", "\\")) or ":" in rel_path:
        raise ValueError("Absolute path, drive prefix, or ADS rejected")
    if "\\" in rel_path:
        raise ValueError("Backslash not permitted in canonical XSP path")
    parts = rel_path.split("/")
    for seg in parts:
        if not seg or seg in (".", ".."):
            raise ValueError(f"Unsafe path segment: {seg!r}")
        stem = seg.split(".", 1)[0].upper()
        if stem in WINDOWS_RESERVED:
            raise ValueError(f"Reserved Windows device name: {seg!r}")
        if seg.endswith(" ") or seg.endswith("."):
            raise ValueError(f"Trailing dot/space in segment: {seg!r}")
    return parts


class XspProtocolVectorTests(unittest.TestCase):
    def setUp(self) -> None:
        self.vectors = json.loads((ROOT / "shared" / "test-vectors" / "xsp_v1_vectors.json").read_text("utf-8"))

    def test_header_fields_and_payload_lengths(self) -> None:
        for entry in self.vectors["frames"]:
            raw = bytes.fromhex(entry["frame_hex"])
            self.assertGreaterEqual(len(raw), 72)
            magic, ver, msg_type, flags, reserved, msg_id, sender, receiver, ts_ms, payload_len = struct.unpack(
                generate_vectors.HEADER_FMT, raw[:72]
            )
            self.assertEqual(magic, b"XSP1")
            self.assertEqual(ver, 0x0100)
            self.assertEqual(msg_type, entry["msg_type"])
            self.assertEqual(flags, entry["flags"])
            self.assertEqual(reserved, 0)
            self.assertEqual(msg_id.hex(), entry["message_id_hex"])
            self.assertEqual(sender.hex(), entry["sender_device_id_hex"])
            self.assertEqual(receiver.hex(), entry["receiver_device_id_hex"])
            self.assertEqual(ts_ms, entry["timestamp_ms"])
            self.assertEqual(len(raw) - 72, payload_len)

    def test_data_chunk_integrity_matches_sha256(self) -> None:
        chunk_entry = next(f for f in self.vectors["frames"] if f["name"] == "DataChunk")
        payload = bytes.fromhex(chunk_entry["frame_hex"])[72:]
        transfer_id, file_id, chunk_idx, offset, data_len, chunk_sha256 = struct.unpack(
            ">16sIQQI32s", payload[:72]
        )
        data = payload[72:]
        self.assertEqual(len(data), data_len)
        self.assertEqual(hashlib.sha256(data).digest(), chunk_sha256)
        self.assertEqual(chunk_sha256.hex(), self.vectors["sample_payload"]["sha256_hex"])

    def test_sas_code_is_6_digits_and_reproducible(self) -> None:
        sas_vec = self.vectors["sas_vector"]
        sender_id = bytes.fromhex(self.vectors["identities"]["sender_device_id_hex"])
        receiver_id = bytes.fromhex(self.vectors["identities"]["receiver_device_id_hex"])
        code = generate_vectors.derive_sas_code(
            bytes.fromhex(sas_vec["shared_secret_hex"]),
            bytes.fromhex(sas_vec["initiator_nonce_hex"]),
            bytes.fromhex(sas_vec["responder_nonce_hex"]),
            sender_id,
            receiver_id,
        )
        self.assertRegex(code, r"^\d{6}$")
        self.assertEqual(code, sas_vec["expected_sas_code"])

    def test_ble_payload_is_20_bytes(self) -> None:
        raw = bytes.fromhex(self.vectors["ble_service_data_vector"]["raw_hex"])
        self.assertEqual(len(raw), 20)
        self.assertEqual(raw[:2], b"XS")

    def test_path_sanitization_blocks_traversal_and_reserved_names(self) -> None:
        self.assertEqual(validate_safe_relative_path("photos/2026/holiday.jpg"), ["photos", "2026", "holiday.jpg"])
        bad_paths = [
            "",
            "/etc/passwd",
            "\\Windows\\System32\\cmd.exe",
            "C:\\Users\\test.txt",
            "../secret.txt",
            "folder/../../escape.bin",
            "folder/./file.bin",
            "folder/CON.txt",
            "NUL",
            "file.txt:zone.identifier",
            "bad\x00name.txt",
            "trailing ",
            "trailing.",
        ]
        for bad in bad_paths:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    validate_safe_relative_path(bad)


if __name__ == "__main__":
    unittest.main()
