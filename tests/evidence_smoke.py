"""Offline acceptance checks for the installed CLI. No network or capture permissions."""
import json
import pathlib
import subprocess
import sys
import tempfile

binary = pathlib.Path(sys.argv[1]).resolve()


def verify(*args, success):
    result = subprocess.run([binary, "verify", *args], text=True, capture_output=True, timeout=10)
    assert result.returncode == (0 if success else 1), result
    return result


with tempfile.TemporaryDirectory() as tmp:
    root = pathlib.Path(tmp)
    healthy = root / "healthy.json"
    partial = root / "partial.json"
    report = root / "audit.json"
    snapshot = {
        "version": 1,
        "kind": "capture",
        "started_at": "2026-01-01T00:00:00Z",
        "finished_at": "2026-01-01T00:00:01Z",
        "scope": {"vantage": "private-fixture", "interface": "offline"},
        "complete": True,
        "capture": {"packets": 1},
        "hosts": [],
    }
    healthy.write_text(json.dumps(snapshot))
    healthy.chmod(0o600)
    assert json.loads(verify(healthy, success=True).stdout)["failed"] == 0
    snapshot["complete"] = False
    snapshot["capture"]["plugin_errors"] = ["private diagnostic"]
    partial.write_text(json.dumps(snapshot))
    partial.chmod(0o600)
    result = verify(healthy, partial, root / "missing", "--output", report, success=False)
    assert "private diagnostic" not in result.stdout and "private-fixture" not in result.stdout
    data = json.loads(report.read_text())
    assert data == json.loads(result.stdout)
    assert data["checked"] == 3 and data["failed"] == 2
    assert set(data["files"][1]["issues"]) == {"plugin_errors", "incomplete"}
    assert report.stat().st_mode & 0o777 == 0o600
    original = healthy.read_bytes()
    verify(healthy, "--output", healthy, success=False)
    assert healthy.read_bytes() == original
    verify(healthy, "--endpoint", "https://example.invalid", success=False)
    print("PASS: offline quality checks, exit status, privacy and input preservation")
