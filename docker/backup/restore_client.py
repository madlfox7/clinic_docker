#!/usr/bin/env python3
"""Run the temporary restore container through the filtered Docker socket."""
import json
import os
import socket
import sys
import uuid

SOCK = os.environ.get("PROXY_SOCKET", "/run/proxy/docker.sock")
IMAGE = "postgres:16.15@sha256:1a6ab3f5345eb6dbe04a1349529caabdb0ab09293a09590fad07b2246bfa4b54"


def fail(msg):
    print(f"restore client: {msg}", file=sys.stderr)
    sys.exit(1)


def request(method, path, body=None, timeout=320):
    data = b"" if body is None else json.dumps(body).encode()
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(SOCK)
        s.sendall(f"{method} {path} HTTP/1.1\r\nHost: docker\r\nConnection: close\r\n"
                  f"Content-Type: application/json\r\nContent-Length: {len(data)}\r\n\r\n".encode() + data)
        raw = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            raw += chunk
    finally:
        s.close()
    head, _, rest = raw.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    status = int(lines[0].split()[1])
    headers = dict((k.strip().lower(), v.strip().lower()) for k, _, v in (l.partition(b":") for l in lines[1:]))
    if headers.get(b"transfer-encoding") == b"chunked":
        out = b""
        while rest:
            size, _, rest = rest.partition(b"\r\n")
            n = int(size.split(b";")[0], 16)
            if n == 0:
                break
            out += rest[:n]
            rest = rest[n + 2:]
        rest = out
    return status, rest


def demux(stream):
    out = {1: b"", 2: b""}
    i = 0
    while i + 8 <= len(stream):
        kind = stream[i]
        n = int.from_bytes(stream[i + 4:i + 8], "big")
        out[kind if kind in out else 1] += stream[i + 8:i + 8 + n]
        i += 8 + n
    return out[1], out[2]


def message(body):
    try:
        return json.loads(body).get("message", "")
    except ValueError:
        return body.decode(errors="replace").strip()


def main():
    if len(sys.argv) != 3:
        fail("usage: restore_client.py <wal_archive volume> <restore_staging volume>")
    wal_volume, staging_volume = sys.argv[1], sys.argv[2]
    name = "clinic-restore-" + uuid.uuid4().hex[:10]
    spec = {
        "Image": IMAGE,
        "Cmd": ["sh", "/restore/restore.sh"],
        "User": "999:999",
        "HostConfig": {
            "NetworkMode": "none",
            "Mounts": [
                {"Type": "volume", "Source": wal_volume, "Target": "/wal_archive", "ReadOnly": True},
                {"Type": "volume", "Source": staging_volume, "Target": "/restore", "ReadOnly": True},
            ],
        },
    }
    cid = None
    try:
        status, body = request("POST", f"/v1.45/containers/create?name={name}", spec)
        if status != 201:
            fail(f"create failed ({status}): {message(body)}")
        cid = json.loads(body)["Id"]
        status, body = request("POST", f"/v1.45/containers/{cid}/start")
        if status != 204:
            fail(f"start failed ({status}): {message(body)}")
        status, body = request("POST", f"/v1.45/containers/{cid}/wait?condition=not-running")
        if status != 200:
            fail(f"wait failed ({status}): {message(body)}")
        code = json.loads(body).get("StatusCode")
        status, logs = request("GET", f"/v1.45/containers/{cid}/logs?stdout=1&stderr=1")
        if status != 200:
            fail(f"logs failed ({status}): {message(logs)}")
        stdout, stderr = demux(logs)
        if code != 0:
            fail(f"restore container exited with {code}: {stderr.decode(errors='replace').strip()}")
        sys.stdout.write(stdout.decode(errors="replace"))
    finally:
        if cid:
            request("DELETE", f"/v1.45/containers/{cid}?force=1&v=1", timeout=30)


if __name__ == "__main__":
    main()
