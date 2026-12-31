"""Offline CLI checks with synthetic evidence."""
import json
import os
import pathlib
import subprocess
import sys
import tempfile

binary = pathlib.Path(sys.argv[1]).resolve()


def memory(*args, success=True):
    result = subprocess.run([binary, "memory", *args], text=True, capture_output=True, timeout=10)
    assert result.returncode == (0 if success else 1), result
    return result.stdout


with tempfile.TemporaryDirectory() as tmp:
    root = pathlib.Path(tmp)
    a, b, page = root / "a.json", root / "b.json", root / "history.html"
    for i, path in enumerate([a, b]):
        path.write_text(json.dumps({
            "version": 1, "kind": "capture", "complete": True,
            "started_at": f"2026-01-01T00:0{i}:00Z",
            "finished_at": f"2026-01-01T00:0{i}:01Z",
            "scope": {"vantage": "<script>alert(1)</script>", "interface": "lab"},
            "capture": {"packets": 2, "dropped_dns": i, "hosts": [{"ip": "192.0.2.1"}]},
        }))
        path.chmod(0o600)
    report = json.loads(memory(b, a))
    assert report["windows"][1]["issues"] == ["dropped_dns"]
    assert report["windows"][1]["baseline_finished_at"] == report["windows"][0]["finished_at"]
    memory(a, b, "--html", "--output", page)
    html = page.read_text()
    assert "192.0.2.1" in html and "dropped_dns" in html
    assert "<script>alert" not in html and "&lt;script&gt;" in html
    assert page.stat().st_mode & 0o777 == 0o600
    memory(a, "--html", success=False)
    memory(a, "--endpoint", "https://example.invalid", success=False)
    memory(a, "--output", a, success=False)
    memory(a, a, success=False)
    print("PASS: chronological reports, quality warnings, escaping and output protection")

    store = root / "store"
    archive = store / "history.json"
    first = json.loads(memory("--store", store, a, a))
    assert len(first["windows"]) == 1
    assert store.stat().st_mode & 0o777 == 0o700
    assert archive.stat().st_mode & 0o777 == 0o600
    assert json.loads(memory("--store", store, b, a)) == report
    assert json.loads(memory("--store", store)) == report
    original = archive.read_bytes()
    memory("--store", store, "--output", archive, success=False)
    alias = root / "alias"
    os.link(archive, alias)
    memory("--store", store, "--output", alias, success=False)
    conflict = json.loads(b.read_text())
    conflict["capture"]["packets"] = 5
    b.write_text(json.dumps(conflict))
    memory("--store", store, b, success=False)
    assert archive.read_bytes() == original
    archive.chmod(0o644)
    memory("--store", store, success=False)
    archive.chmod(0o600)
    retained = json.loads(memory("--store", store, a, "--keep-last", "1"))
    assert len(retained["windows"]) == 1
    assert retained["windows"][0]["snapshot_id"] == report["windows"][1]["snapshot_id"]
    assert len(json.loads(archive.read_text())["snapshots"]) == 1
    memory("--store", store, a, "--keep-last", "0", success=False)
    memory(a, "--keep-last", "1", success=False)
    archive.write_text("{}")
    memory("--store", store, a, success=False)
    assert archive.read_text() == "{}"
    print("PASS: persistent imports, deduplication, permissions and preservation")
