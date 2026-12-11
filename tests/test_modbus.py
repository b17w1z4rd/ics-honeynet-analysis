import struct

import pytest

from ics_honeynet.modbus import parse_request, build_response, ModbusRequest


def _frame(unit, fc, body=b"", tid=1):
    pdu = struct.pack(">B", fc) + body
    length = len(pdu) + 1
    return struct.pack(">HHHB", tid, 0, length, unit) + pdu


def test_parse_read_holding_registers():
    frame = _frame(1, 3, struct.pack(">HH", 0, 10))
    req = parse_request(frame)
    assert req.function_code == 3
    assert req.function_name == "read_holding_registers"
    assert req.unit_id == 1
    assert req.decode_fields() == {"start_address": 0, "quantity": 10}


def test_parse_rejects_non_modbus():
    bad = struct.pack(">HHHB", 1, 99, 2, 1) + b"\x03"
    with pytest.raises(ValueError):
        parse_request(bad)


def test_parse_rejects_short_frame():
    with pytest.raises(ValueError):
        parse_request(b"\x00\x01")


def test_response_read_registers_length():
    req = parse_request(_frame(1, 3, struct.pack(">HH", 0, 5)))
    resp = build_response(req, register_value=0)
    # MBAP(7) + fc(1) + bytecount(1) + 5*2
    assert len(resp) == 7 + 1 + 1 + 10
    # byte count field equals 10
    assert resp[8] == 10


def test_response_read_bits_bytecount():
    req = parse_request(_frame(1, 1, struct.pack(">HH", 0, 9)))  # 9 coils -> 2 bytes
    resp = build_response(req)
    assert resp[8] == 2


def test_response_write_ack_echoes_body():
    body = struct.pack(">HH", 7, 0xABCD)
    req = parse_request(_frame(1, 6, body))
    resp = build_response(req)
    assert resp[7] == 6            # function code echoed
    assert resp[8:12] == body      # address + value echoed


def test_response_illegal_function_exception():
    req = parse_request(_frame(1, 99, b""))
    resp = build_response(req)
    assert resp[7] == (99 | 0x80)  # exception bit set
    assert resp[8] == 0x01         # illegal function


def test_make_record_shape():
    from ics_honeynet.modbus import make_record
    req = ModbusRequest(1, 0, 1, 3, struct.pack(">HH", 0, 2))
    rec = make_record("10.0.0.5", 44000, req, b"\x00")
    assert rec["src_ip"] == "10.0.0.5"
    assert rec["function"] == "read_holding_registers"
    assert rec["fields"] == {"start_address": 0, "quantity": 2}
    assert "raw_hex" in rec and "timestamp" in rec
