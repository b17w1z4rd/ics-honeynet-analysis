"""Spin the real threaded server on a loopback port and exchange one frame."""
import socket
import struct
import threading
import time
from pathlib import Path

from ics_honeynet import modbus
from ics_honeynet.analyze import analyze, read_interactions


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_server_logs_and_responds(tmp_path):
    port = _free_port()
    log = tmp_path / "interactions.jsonl"

    handler = type("H", (modbus._Handler,), {
        "logger": modbus._InteractionLogger(log),
        "banner_value": 0,
    })

    class Server(modbus.socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    srv = Server(("127.0.0.1", port), handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        time.sleep(0.1)
        c = socket.create_connection(("127.0.0.1", port), timeout=5)
        # read holding registers, 3 regs from addr 0
        frame = struct.pack(">HHHB", 1, 0, 6, 1) + struct.pack(">BHH", 3, 0, 3)
        c.sendall(frame)
        resp = c.recv(1024)
        c.close()
    finally:
        srv.shutdown()
        srv.server_close()

    # response: byte count = 6 (3 registers * 2 bytes)
    assert resp[8] == 6

    time.sleep(0.1)
    interactions = read_interactions(log)
    assert len(interactions) == 1
    assert interactions[0]["function"] == "read_holding_registers"

    a = analyze(interactions)
    assert a.total == 1
    assert a.unique_sources == 1
