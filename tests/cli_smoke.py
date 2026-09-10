#!/usr/bin/env python3
"""Offline/loopback CLI acceptance checks. Usage: python3 tests/cli_smoke.py /path/to/darkprobe"""
import json
import pathlib
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

binary = str(pathlib.Path(sys.argv[1]).resolve())


def run(*args, ok=True):
    result = subprocess.run([binary, *map(str, args)], capture_output=True, text=True, timeout=15)
    assert (result.returncode == 0) == ok, (args, result.returncode, result.stdout, result.stderr)
    return result


def accept_loop(listener):
    while True:
        try:
            conn, _ = listener.accept()
            conn.close()
        except OSError:
            return


with tempfile.TemporaryDirectory(prefix="darkprobe-cli-") as directory:
    root = pathlib.Path(directory)
    first = socket.socket()
    second = socket.socket()
    first.bind(("127.0.0.1", 0))
    second.bind(("127.0.0.1", 0))  # reserved but not listening yet
    first.listen()
    threading.Thread(target=accept_loop, args=(first,), daemon=True).start()
    p1, p2 = first.getsockname()[1], second.getsockname()[1]
    options = ["--subnet", "127.0.0.1/32", "--ports", f"{p1},{p2}", "--no-dns", "--timeout", "100ms", "--concurrency", "2", "--vantage", "cli-lab", "--endpoint", ""]
    paths = [root / f"scan-{i}.json" for i in range(3)]
    result = run("discover", *options, "--snapshot", paths[0], "--json")
    assert json.loads(result.stdout)[0]["open_ports"] == [p1]
    second.listen()
    threading.Thread(target=accept_loop, args=(second,), daemon=True).start()
    for path in paths[1:]:
        run("discover", *options, "--snapshot", path)
    diff = json.loads(run("diff", paths[0], paths[1], "--json").stdout)
    assert diff["changed"][0]["opened_ports"] == [p2], diff
    pending = json.loads(run("monitor", *paths[:2], "--confirm", "2").stdout)
    assert pending["alerts"][0]["status"] == "pending", pending
    confirmed = json.loads(run("monitor", *paths, "--confirm", "2").stdout)
    assert confirmed["alerts"][0]["status"] == "confirmed", confirmed
    assert len(confirmed["alerts"][0]["evidence"]) == 2
    timeline = json.loads(run("timeline", *paths).stdout)
    assert len(timeline) == 1 and len(timeline[0]["observations"]) == 3, timeline
    topology = json.loads(run("topology", *paths[:2]).stdout)
    assert topology["segments"][0]["service_changes"][0]["kind"] == "port_opened", topology
    incompatible = json.loads(paths[1].read_text())
    incompatible["scope"]["vantage"] = "different-lab"
    bad = root / "bad.json"
    bad.write_text(json.dumps(incompatible))
    run("diff", paths[0], bad, ok=False)
    run("discover", *options, "--snapshot", paths[0], "--output", paths[0], ok=False)
    run("discover", "--subnet", "127.0.0.1/32", "--ports", "bad", ok=False)
    print("PASS discovery, snapshots, diff, monitoring, identity timeline, topology, invalid inputs")

    # Generate an Ethernet/IPv4/UDP/DNS response: NXDOMAIN for missing.example.
    question = b"\x07missing\x07example\0" + struct.pack("!HH", 1, 1)
    dns = struct.pack("!HHHHHH", 7, 0x8183, 1, 0, 0, 0) + question
    udp = struct.pack("!HHHH", 53, 53000, 8 + len(dns), 0) + dns
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, socket.inet_aton("192.0.2.53"), socket.inet_aton("192.0.2.1"))
    frame = bytes.fromhex("0200000000010200000000350800") + ip + udp
    capture = root / "input.pcap"
    capture.write_bytes(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + struct.pack("<IIII", 1788998400, 0, len(frame), len(frame)) + frame)
    replay = json.loads(run("replay", capture, "--snapshot", root / "capture.json", "--vantage", "capture-lab").stdout)
    assert replay["events"][0]["kind"] == "dns_failure", replay
    assert json.loads((root / "capture.json").read_text())["complete"]
    print("PASS offline capture replay and capture snapshot")

    state = root / "watch"
    run("watch", *options, "--count", "2", "--interval", "1ms", "--state-dir", state)
    assert len(list(state.glob("*.json"))) == 2
    stop_state = root / "interrupt"
    process = subprocess.Popen([binary, "watch", *options, "--interval", "1h", "--state-dir", str(stop_state)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        deadline = time.monotonic() + 10
        while not list(stop_state.glob("*.json")) and process.poll() is None and time.monotonic() < deadline:
            time.sleep(0.02)
        assert list(stop_state.glob("*.json")), "watch did not save its baseline"
        process.send_signal(signal.SIGINT)
        stdout, stderr = process.communicate(timeout=3)
        assert process.returncode == 1 and "context canceled" in stderr, (stdout, stderr, process.returncode)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
    first.close()
    second.close()
    print("PASS bounded watch and clean interrupt")
