#!/usr/bin/env python3
"""Deterministic generator and verifier for XSP v1.0 binary test vectors."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import struct
import sys
from pathlib import Path
from typing import Any

MAGIC = b"XSP1"
VERSION_1_0 = 0x0100
HEADER_FMT = ">4sHHHH16s16s16sQI"
HEADER_SIZE = struct.calcsize(HEADER_FMT)
assert HEADER_SIZE == 72


def pack_str16(value: str) -> bytes:
    raw = value.encode("utf-8")
    if len(raw) > 65535:
        raise ValueError("str16 exceeds 65535 bytes")
    return struct.pack(">H", len(raw)) + raw


def encode_frame(
    msg_type: int,
    flags: int,
    message_id: bytes,
    sender_device_id: bytes,
    receiver_device_id: bytes,
    timestamp_ms: int,
    payload: bytes,
) -> bytes:
    assert len(message_id) == 16
    assert len(sender_device_id) == 16
    assert len(receiver_device_id) == 16
    header = struct.pack(
        HEADER_FMT,
        MAGIC,
        VERSION_1_0,
        msg_type,
        flags,
        0,
        message_id,
        sender_device_id,
        receiver_device_id,
        timestamp_ms,
        len(payload),
    )
    return header + payload


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = bytearray()
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm.extend(t)
        counter += 1
    return bytes(okm[:length])


def derive_sas_code(
    shared_secret: bytes,
    initiator_nonce: bytes,
    responder_nonce: bytes,
    initiator_id: bytes,
    responder_id: bytes,
) -> str:
    info = b"XSP1-SAS" + initiator_id + responder_id
    derived = hkdf_sha256(shared_secret, initiator_nonce + responder_nonce, info, 4)
    val = struct.unpack(">I", derived)[0] % 1_000_000
    return f"{val:06d}"


def build_vectors() -> dict[str, Any]:
    sender_pubkey = bytes(range(0x10, 0x30))
    receiver_pubkey = bytes(range(0x30, 0x50))
    sender_id = hashlib.sha256(sender_pubkey).digest()[:16]
    receiver_id = hashlib.sha256(receiver_pubkey).digest()[:16]
    broadcast_id = b"\x00" * 16
    timestamp_ms = 1_796_290_000_123

    # Vector 1: DiscoveryAnnounce
    msg_id_1 = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")
    disc_payload = (
        struct.pack(">BIHHHI32s", 1, 0b00001111, 48555, 48556, 8, 524288, sender_pubkey)
        + pack_str16("Pixel 9 Pro")
        + pack_str16("Google Pixel 9 Pro")
    )
    disc_frame = encode_frame(0x0001, 0x0000, msg_id_1, sender_id, broadcast_id, timestamp_ms, disc_payload)

    # Vector 2: Hello
    msg_id_2 = bytes.fromhex("1112131415161718191a1b1c1d1e1f20")
    nonce_init = bytes(range(0x40, 0x60))
    x25519_pub = bytes(range(0x60, 0x80))
    sig_dummy = bytes(range(0x80, 0xC0))
    hello_payload = struct.pack(
        ">HHHIHI32s32s32s64s",
        0x0100,
        0x0100,
        0x0000,
        0b00001011,
        8,
        524288,
        nonce_init,
        x25519_pub,
        sender_pubkey,
        sig_dummy,
    )
    hello_frame = encode_frame(0x0003, 0x0001, msg_id_2, sender_id, receiver_id, timestamp_ms + 10, hello_payload)

    # Vector 3: TransferOffer (1 file: photos/holiday.jpg, 1024 bytes)
    msg_id_3 = bytes.fromhex("2122232425262728292a2b2c2d2e2f30")
    transfer_id = bytes.fromhex("a0a1a2a3a4a5a6a7a8a9aaabacadaeaf")
    sample_data = b"XShare-Payload-Test-Data-" * 4
    sample_sha256 = hashlib.sha256(sample_data).digest()
    offer_payload = (
        struct.pack(">16sQIQI", transfer_id, timestamp_ms + 120_000, 1, len(sample_data), 524288)
        + pack_str16("Pixel 9 Pro")
        + struct.pack(">IQQB32s", 0, len(sample_data), timestamp_ms - 5000, 0, sample_sha256)
        + pack_str16("photos/holiday.bin")
        + pack_str16("application/octet-stream")
    )
    offer_frame = encode_frame(0x0010, 0x0001, msg_id_3, sender_id, receiver_id, timestamp_ms + 25, offer_payload)

    # Vector 4: DataChunk
    msg_id_4 = bytes.fromhex("3132333435363738393a3b3c3d3e3f40")
    chunk_payload = (
        struct.pack(">16sIQQI32s", transfer_id, 0, 0, 0, len(sample_data), sample_sha256)
        + sample_data
    )
    chunk_frame = encode_frame(0x0020, 0x0009, msg_id_4, sender_id, receiver_id, timestamp_ms + 40, chunk_payload)

    # Vector 5: ChunkAck
    msg_id_5 = bytes.fromhex("4142434445464748494a4b4c4d4e4f50")
    ack_payload = struct.pack(">16sIQBI", transfer_id, 0, 0, 0, 16)
    ack_frame = encode_frame(0x0021, 0x0000, msg_id_5, receiver_id, sender_id, timestamp_ms + 45, ack_payload)

    # Vector 6: Error
    msg_id_6 = bytes.fromhex("5152535455565758595a5b5c5d5e5f60")
    err_payload = struct.pack(">HB", 1007, 1) + pack_str16("Path traversal rejected")
    err_frame = encode_frame(0x00FF, 0x0000, msg_id_6, receiver_id, sender_id, timestamp_ms + 50, err_payload)

    # Vector 7: BLE 20-byte service data
    ble_data = struct.pack(">2sBB8sBH4sB", b"XS", 0x10, 1, sender_id[:8], 0x07, 48555, bytes([192, 168, 1, 42]), 0xA5)
    assert len(ble_data) == 20

    # Vector 8: SAS pairing code derivation
    shared_secret = bytes(range(0x01, 0x21))
    nonce_resp = bytes(range(0xA0, 0xC0))
    sas_code = derive_sas_code(shared_secret, nonce_init, nonce_resp, sender_id, receiver_id)

    return {
        "schema_version": "1.0",
        "header_size_bytes": HEADER_SIZE,
        "identities": {
            "sender_ed25519_pubkey_hex": sender_pubkey.hex(),
            "sender_device_id_hex": sender_id.hex(),
            "receiver_ed25519_pubkey_hex": receiver_pubkey.hex(),
            "receiver_device_id_hex": receiver_id.hex(),
        },
        "sas_vector": {
            "shared_secret_hex": shared_secret.hex(),
            "initiator_nonce_hex": nonce_init.hex(),
            "responder_nonce_hex": nonce_resp.hex(),
            "expected_sas_code": sas_code,
        },
        "ble_service_data_vector": {
            "os_type": 1,
            "flags": 7,
            "port": 48555,
            "ipv4": "192.168.1.42",
            "crc8": 0xA5,
            "raw_hex": ble_data.hex(),
        },
        "sample_payload": {
            "utf8": sample_data.decode("utf-8"),
            "sha256_hex": sample_sha256.hex(),
            "length": len(sample_data),
        },
        "frames": [
            {
                "name": "DiscoveryAnnounce",
                "msg_type": 1,
                "flags": 0,
                "message_id_hex": msg_id_1.hex(),
                "sender_device_id_hex": sender_id.hex(),
                "receiver_device_id_hex": broadcast_id.hex(),
                "timestamp_ms": timestamp_ms,
                "frame_hex": disc_frame.hex(),
            },
            {
                "name": "Hello",
                "msg_type": 3,
                "flags": 1,
                "message_id_hex": msg_id_2.hex(),
                "sender_device_id_hex": sender_id.hex(),
                "receiver_device_id_hex": receiver_id.hex(),
                "timestamp_ms": timestamp_ms + 10,
                "frame_hex": hello_frame.hex(),
            },
            {
                "name": "TransferOffer",
                "msg_type": 16,
                "flags": 1,
                "message_id_hex": msg_id_3.hex(),
                "sender_device_id_hex": sender_id.hex(),
                "receiver_device_id_hex": receiver_id.hex(),
                "timestamp_ms": timestamp_ms + 25,
                "frame_hex": offer_frame.hex(),
            },
            {
                "name": "DataChunk",
                "msg_type": 32,
                "flags": 9,
                "message_id_hex": msg_id_4.hex(),
                "sender_device_id_hex": sender_id.hex(),
                "receiver_device_id_hex": receiver_id.hex(),
                "timestamp_ms": timestamp_ms + 40,
                "frame_hex": chunk_frame.hex(),
            },
            {
                "name": "ChunkAck",
                "msg_type": 33,
                "flags": 0,
                "message_id_hex": msg_id_5.hex(),
                "sender_device_id_hex": receiver_id.hex(),
                "receiver_device_id_hex": sender_id.hex(),
                "timestamp_ms": timestamp_ms + 45,
                "frame_hex": ack_frame.hex(),
            },
            {
                "name": "Error",
                "msg_type": 255,
                "flags": 0,
                "message_id_hex": msg_id_6.hex(),
                "sender_device_id_hex": receiver_id.hex(),
                "receiver_device_id_hex": sender_id.hex(),
                "timestamp_ms": timestamp_ms + 50,
                "frame_hex": err_frame.hex(),
            },
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--verify", action="store_true", help="Verify committed vectors match generator output")
    parser.add_argument("--stdout", action="store_true", help="Print generated vectors JSON to stdout")
    args = parser.parse_args()

    out_path = Path(__file__).with_name("xsp_v1_vectors.json")
    generated = build_vectors()
    rendered = json.dumps(generated, indent=2) + "\n"

    if args.stdout:
        sys.stdout.write(rendered)
        return 0

    if args.verify:
        if not out_path.exists():
            print(f"Missing vector file: {out_path}", file=sys.stderr)
            return 1
        existing = out_path.read_text(encoding="utf-8")
        if existing != rendered:
            print("Vector mismatch! Re-run without --verify to regenerate.", file=sys.stderr)
            return 1
        print(f"Verified {len(generated['frames'])} canonical XSP v1.0 frames + SAS + BLE vectors.")
        return 0

    out_path.write_text(rendered, encoding="utf-8")
    print(f"Wrote {out_path} ({len(generated['frames'])} frames).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
