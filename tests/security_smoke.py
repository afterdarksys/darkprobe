"""Offline checks for credential warnings and audience-bound token minting."""
import base64
import json
import os
import pathlib
import subprocess
import sys
import tempfile

client = pathlib.Path(sys.argv[1]).resolve()
daemon = pathlib.Path(sys.argv[2]).resolve()


def run(binary, *args, success=True):
    result = subprocess.run([binary, *map(str, args)], text=True, capture_output=True, timeout=10)
    assert (result.returncode == 0) == success, (result.returncode, result.stderr)
    return result


with tempfile.TemporaryDirectory() as tmp:
    root = pathlib.Path(tmp)
    secret = os.urandom(32).hex()
    secret_file, token_file = root / "secret", root / "token.json"
    secret_file.write_text(secret + "\n")
    secret_file.chmod(0o600)
    result = run(client, "token", "--jwt-secret-file", secret_file,
                 "--jwt-issuer", "lab", "--output", token_file)
    assert not result.stdout and secret not in result.stderr
    token = json.loads(token_file.read_text())["token"]
    encoded = token.split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)))
    assert claims["aud"] == ["darkprobed"] and claims["iss"] == "lab"
    assert claims["exp"] - claims["iat"] == 3600
    assert token_file.stat().st_mode & 0o777 == 0o600
    run(client, "token", "--jwt-secret-file", secret_file, "--output", secret_file, success=False)
    assert secret_file.read_text() == secret + "\n"

    # These fail before any network work because required options are absent.
    for binary, args, replacement in [
        (client, ["discover", "--api-key", secret], "--api-key-file"),
        (daemon, ["--jwt-secret", secret], "--jwt-secret-file"),
        (daemon, ["--jwt-secret="], "--jwt-secret-file"),
    ]:
        result = run(binary, *args, success=False)
        assert "deprecated" in result.stderr and replacement in result.stderr
        assert secret not in result.stderr and secret not in result.stdout
    print("PASS: private audience-bound tokens, output protection, credential deprecation warnings")
