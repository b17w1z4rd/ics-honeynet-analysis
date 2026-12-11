"""A low-interaction Modbus/TCP honeypot.

It speaks just enough Modbus to look like a reachable PLC to a scanner —
parsing the MBAP header and function code, returning plausible canned
responses, and *logging every request as structured JSON*. It does not
emulate real process logic and holds no real control capability; the point is
to capture who is probing OT ports and how.

Parsing and response construction are pure functions so the protocol logic is
unit-testable with no sockets involved.

Reference: Modbus Application Protocol v1.1b3.
"""
from __future__ import annotations

import json
import socket
import socketserver
import struct
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

# Function codes we recognise (for decoding/labelling).
FUNCTION_NAMES = {
    1: "read_coils",
    2: "read_discrete_inputs",
    3: "read_holding_registers",
    4: "read_input_registers",
    5: "write_single_coil",
    6: "write_single_register",
    15: "write_multiple_coils",
    16: "write_multiple_registers",
    17: "report_server_id",
}
_READ_REGISTERS = {3, 4}
_READ_BITS = {1, 2}
_WRITE_ACK = {5, 6, 15, 16}

ILLEGAL_FUNCTION = 0x01


@dataclass
class ModbusRequest:
    transaction_id: int
    protocol_id: int
    unit_id: int
    function_code: int
    data: bytes  # PDU payload after the function code

    @property
    def function_name(self) -> str:
        return FUNCTION_NAMES.get(self.function_code, f"unknown_{self.function_code}")

    def decode_fields(self) -> dict:
        """Best-effort decode of common request bodies for the log."""
        out: dict[str, int] = {}
        try:
            if self.function_code in (_READ_REGISTERS | _READ_BITS):
                addr, qty = struct.unpack(">HH", self.data[:4])
                out = {"start_address": addr, "quantity": qty}
            elif self.function_code in (5, 6):
                addr, val = struct.unpack(">HH", self.data[:4])
                out = {"address": addr, "value": val}
            elif self.function_code in (15, 16):
                addr, qty = struct.unpack(">HH", self.data[:4])
                out = {"start_address": addr, "quantity": qty}
        except struct.error:
            pass
        return out


def parse_request(frame: bytes) -> ModbusRequest:
    """Parse a Modbus/TCP ADU. Raises ValueError on a malformed frame."""
    if len(frame) < 8:
        raise ValueError("frame too short for MBAP header + function code")
    transaction_id, protocol_id, length, unit_id = struct.unpack(">HHHB", frame[:7])
    if protocol_id != 0:
        raise ValueError(f"not Modbus (protocol id {protocol_id})")
    function_code = frame[7]
    # length counts unit_id (1) + PDU; PDU payload is everything after fc.
    data = frame[8 : 7 + length]
    return ModbusRequest(transaction_id, protocol_id, unit_id, function_code, data)


def _mbap(req: ModbusRequest, pdu: bytes) -> bytes:
    length = len(pdu) + 1  # + unit id
    return struct.pack(">HHHB", req.transaction_id, req.protocol_id, length, req.unit_id) + pdu


def build_response(req: ModbusRequest, register_value: int = 0) -> bytes:
    """Construct a plausible canned response for the request."""
    fc = req.function_code
    fields = req.decode_fields()

    if fc in _READ_REGISTERS:
        qty = max(1, min(fields.get("quantity", 1), 125))
        payload = struct.pack(">H", register_value) * qty
        pdu = struct.pack(">BB", fc, len(payload)) + payload
        return _mbap(req, pdu)

    if fc in _READ_BITS:
        qty = max(1, min(fields.get("quantity", 1), 2000))
        byte_count = (qty + 7) // 8
        pdu = struct.pack(">BB", fc, byte_count) + (b"\x00" * byte_count)
        return _mbap(req, pdu)

    if fc in _WRITE_ACK:
        # Echo the first four payload bytes (address + value/qty), as a real
        # device does for these function codes.
        echo = (req.data[:4]).ljust(4, b"\x00")
        pdu = struct.pack(">B", fc) + echo
        return _mbap(req, pdu)

    # Anything else: Modbus exception "illegal function".
    pdu = struct.pack(">BB", fc | 0x80, ILLEGAL_FUNCTION)
    return _mbap(req, pdu)


class _InteractionLogger:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def log(self, record: dict) -> None:
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")


def make_record(src_ip: str, src_port: int, req: ModbusRequest, raw: bytes) -> dict:
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "src_ip": src_ip,
        "src_port": src_port,
        "unit_id": req.unit_id,
        "function_code": req.function_code,
        "function": req.function_name,
        "fields": req.decode_fields(),
        "raw_hex": raw.hex(),
    }


class _Handler(socketserver.BaseRequestHandler):
    logger: _InteractionLogger
    banner_value: int = 0

    def handle(self) -> None:
        src_ip, src_port = self.client_address[:2]
        conn: socket.socket = self.request
        conn.settimeout(10)
        try:
            while True:
                raw = conn.recv(1024)
                if not raw:
                    break
                try:
                    req = parse_request(raw)
                except ValueError:
                    # Log the malformed probe and drop the connection.
                    self.logger.log({
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "src_ip": src_ip, "src_port": src_port,
                        "malformed": True, "raw_hex": raw.hex(),
                    })
                    break
                self.logger.log(make_record(src_ip, src_port, req, raw))
                conn.sendall(build_response(req, self.banner_value))
        except (socket.timeout, ConnectionError):
            pass


def serve(host: str = "0.0.0.0", port: int = 5020,
          log_path: str | Path = "interactions.jsonl",
          register_value: int = 0) -> None:
    """Run the honeypot (blocking). Default port 5020 to avoid needing root."""
    handler = type("BoundHandler", (_Handler,), {
        "logger": _InteractionLogger(Path(log_path)),
        "banner_value": register_value,
    })

    class Server(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    with Server((host, port), handler) as srv:
        print(f"modbus honeypot listening on {host}:{port}, logging -> {log_path}")
        srv.serve_forever()
