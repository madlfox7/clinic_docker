#!/usr/bin/env python3
"""Filtering proxy between backup and the Docker socket (Python stdlib only)."""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import signal
import socket
import socketserver
import struct
import sys
import threading
import time
from urllib.parse import parse_qs, unquote, urlsplit

DOCKER_SOCK = "/var/run/docker.sock"
LISTEN_SOCK = os.environ.get("PROXY_LISTEN_SOCK", "/run/proxy/docker.sock")
CONFIG = os.environ.get("PROXY_ALLOWLIST", "/etc/socket_proxy/allowlist.json")
DB_HOST = os.environ.get("PGHOST", "db")
DB_NAME = os.environ.get("PGDATABASE", "clinic")
DB_USER = "clinic_socket_proxy"
DB_PASSWORD_FILE = "/run/secrets/socket_proxy_db_password"
CLIENT_GID = 999
HEADER_LIMIT = 8192
DOCKER_TIMEOUT = 30

with open(CONFIG, encoding="utf-8") as fh:
    CFG = json.load(fh)

LABEL = CFG["label"]
ALLOWED_VOLUMES = {v["target"]: os.environ.get(v["env"], "") for v in CFG["volumes"]}
VERSION_PREFIX = re.compile(r"^/v\d+(\.\d+)?(?=/)")
CONTAINER_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
CONTAINER_NAME = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,80}$")
VOLUME_NAME = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]*$")

lock = threading.Lock()
active = {}  # container id -> created time


class Denied(Exception):
    """reason, and optionally the method and path seen so far (for the audit row)."""

    def __init__(self, reason, method=None, target=None):
        super().__init__(reason)
        self.method = method
        self.target = target


def log(msg):
    print(msg, flush=True)


# ---------------------------------------------------------------- PostgreSQL (audit)
def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("database connection closed")
        buf += chunk
    return buf


def _pg_read(sock):
    kind = _recv_exact(sock, 1)
    (length,) = struct.unpack("!I", _recv_exact(sock, 4))
    return kind, _recv_exact(sock, length - 4)


def _pg_send(sock, kind, payload):
    sock.sendall(kind + struct.pack("!I", len(payload) + 4) + payload)


def _pg_error(body):
    parts = [p[1:].decode(errors="replace") for p in body.split(b"\x00") if p]
    return "; ".join(parts)[:200]


def _scram(sock, password):
    nonce = secrets.token_hex(16)
    first_bare = f"n=,r={nonce}".encode()
    mech = b"SCRAM-SHA-256"
    initial = b"n,," + first_bare
    _pg_send(sock, b"p", mech + b"\x00" + struct.pack("!I", len(initial)) + initial)
    kind, body = _pg_read(sock)
    if kind != b"R" or struct.unpack("!I", body[:4])[0] != 11:
        raise OSError("unexpected SASL reply: " + (kind.decode(errors="replace")))
    server_first = body[4:].decode()
    attrs = dict(item.split("=", 1) for item in server_first.split(","))
    if not attrs["r"].startswith(nonce):
        raise OSError("SASL nonce mismatch")
    salted = hashlib.pbkdf2_hmac("sha256", password.encode(), base64.b64decode(attrs["s"]), int(attrs["i"]))
    client_key = hmac.new(salted, b"Client Key", "sha256").digest()
    stored_key = hashlib.sha256(client_key).digest()
    final_bare = f"c=biws,r={attrs['r']}"
    auth_msg = first_bare + b"," + server_first.encode() + b"," + final_bare.encode()
    signature = hmac.new(stored_key, auth_msg, "sha256").digest()
    proof = bytes(a ^ b for a, b in zip(client_key, signature))
    _pg_send(sock, b"p", (final_bare + ",p=" + base64.b64encode(proof).decode()).encode())
    while True:
        kind, body = _pg_read(sock)
        if kind == b"E":
            raise OSError("authentication failed: " + _pg_error(body))
        if kind == b"R":
            if struct.unpack("!I", body[:4])[0] == 0:
                break
            continue
    while True:
        kind, body = _pg_read(sock)
        if kind == b"E":
            raise OSError("startup failed: " + _pg_error(body))
        if kind == b"Z":
            return


def audit(allowed, method, path, reason):
    """Write one audit row; raise on any failure (the request is then refused)."""
    with open(DB_PASSWORD_FILE, encoding="utf-8") as fh:
        password = fh.read().strip()
    sock = socket.create_connection((DB_HOST, 5432), timeout=5)
    try:
        params = b"user\x00" + DB_USER.encode() + b"\x00database\x00" + DB_NAME.encode() + b"\x00\x00"
        sock.sendall(struct.pack("!II", len(params) + 8, 196608) + params)
        return_ready = False
        while True:
            kind, body = _pg_read(sock)
            if kind == b"E":
                raise OSError("startup failed: " + _pg_error(body))
            if kind != b"R":
                continue
            code = struct.unpack("!I", body[:4])[0]
            if code == 0:
                break
            if code == 10:
                _scram(sock, password)
                return_ready = True
                break
            raise OSError(f"unsupported authentication method {code}")
        if not return_ready:
            while True:
                kind, body = _pg_read(sock)
                if kind == b"Z":
                    break
                if kind == b"E":
                    raise OSError("startup failed: " + _pg_error(body))
        query = "SELECT public.record_socket_proxy_event(%s, %s, %s, %s)" % (
            "true" if allowed else "false", _lit(method), _lit(path), _lit(reason))
        _pg_send(sock, b"Q", query.encode() + b"\x00")
        error = None
        while True:
            kind, body = _pg_read(sock)
            if kind == b"E":
                error = _pg_error(body)
            if kind == b"Z":
                break
        if error:
            raise OSError("audit insert failed: " + error)
        _pg_send(sock, b"X", b"")
    finally:
        sock.close()


def _lit(value):
    return "'" + str(value).replace("'", "''") + "'"


# ---------------------------------------------------------------- Docker API over unix socket
def docker_request(method, path, body=b"", timeout=DOCKER_TIMEOUT):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(DOCKER_SOCK)
        head = (f"{method} {path} HTTP/1.1\r\nHost: docker\r\nConnection: close\r\n"
                f"Content-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n").encode()
        s.sendall(head + body)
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
    headers = {}
    for line in lines[1:]:
        k, _, v = line.partition(b":")
        headers[k.strip().lower()] = v.strip().lower()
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
    return status, head + b"\r\n\r\n", rest, raw


def docker_raw(request_bytes, timeout):
    """Forward a validated request and return the raw HTTP response."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(DOCKER_SOCK)
        s.sendall(request_bytes)
        raw = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            raw += chunk
    finally:
        s.close()
    return raw


def owned(cid):
    status, _, body, _ = docker_request("GET", f"/containers/{cid}/json")
    if status != 200:
        return None
    info = json.loads(body)
    labels = (info.get("Config") or {}).get("Labels") or {}
    if labels.get(LABEL) != "1":
        return None
    return info


def remove_container(cid):
    docker_request("DELETE", f"/containers/{cid}?force=1&v=1")
    active.pop(cid, None)


def cleanup_leftovers():
    filters = json.dumps({"label": [f"{LABEL}=1"]})
    from urllib.parse import quote
    status, _, body, _ = docker_request("GET", "/containers/json?all=1&filters=" + quote(filters))
    if status != 200:
        return
    for c in json.loads(body):
        remove_container(c["Id"])
        log(f"removed leftover restore container {c['Id'][:12]}")


def reaper():
    limit = CFG["container_timeout_seconds"]
    while True:
        time.sleep(10)
        with lock:
            for cid, started in list(active.items()):
                if time.monotonic() - started > limit:
                    remove_container(cid)
                    log(f"removed restore container {cid[:12]} after timeout")
            for cid in list(active):
                if owned(cid) is None:
                    active.pop(cid, None)


# ---------------------------------------------------------------- allowlist
def check_query(query, allowed):
    params = parse_qs(query, keep_blank_values=True, strict_parsing=False)
    for key, values in params.items():
        if key not in allowed:
            raise Denied(f"query parameter {key[:30]} is not allowed")
        if len(values) != 1:
            raise Denied(f"query parameter {key[:30]} repeated")
    return {k: v[0] for k, v in params.items()}


def check_create(query, body):
    q = check_query(query, {"name"})
    name = q.get("name", "")
    if name and not (name.startswith(CFG["name_prefix"]) and CONTAINER_NAME.match(name)):
        raise Denied("container name is not allowed")
    try:
        spec = json.loads(body or b"{}")
    except ValueError:
        raise Denied("body is not valid JSON")
    if not isinstance(spec, dict):
        raise Denied("body is not a JSON object")
    extra = set(spec) - {"Image", "Cmd", "User", "HostConfig", "NetworkDisabled"}
    if extra:
        raise Denied("field not allowed: " + ",".join(sorted(extra))[:80])
    if spec.get("Image") != CFG["image"]:
        raise Denied("image is not allowed")
    if spec.get("Cmd") != CFG["cmd"]:
        raise Denied("command is not allowed")
    if spec.get("User") != CFG["user"]:
        raise Denied("user is not allowed")
    host = spec.get("HostConfig") or {}
    if not isinstance(host, dict):
        raise Denied("HostConfig is not an object")
    if host.get("Privileged"):
        raise Denied("Privileged is not allowed")
    extra = set(k for k, v in host.items() if v not in (None, False, [], {}, "", 0)) - {"NetworkMode", "Mounts"}
    if extra:
        raise Denied("HostConfig field not allowed: " + ",".join(sorted(extra))[:80])
    if host.get("NetworkMode") != CFG["network_mode"]:
        raise Denied("network must be none")
    mounts = host.get("Mounts")
    if not isinstance(mounts, list) or len(mounts) != len(CFG["volumes"]):
        raise Denied("exactly the allowed volumes must be mounted")
    seen = set()
    for m in mounts:
        if not isinstance(m, dict):
            raise Denied("invalid mount")
        if m.get("Type") != "volume":
            raise Denied("only named volumes are allowed")
        extra = set(m) - {"Type", "Source", "Target", "ReadOnly", "VolumeOptions"}
        if extra or m.get("VolumeOptions") not in (None, {}):
            raise Denied("mount option not allowed")
        if m.get("ReadOnly") is not True:
            raise Denied("volumes must be mounted read-only")
        source = m.get("Source") or ""
        match = [v for v in CFG["volumes"] if v["target"] == m.get("Target")]
        if not match or not VOLUME_NAME.match(source) or source != ALLOWED_VOLUMES.get(m.get("Target")):
            raise Denied("volume is not allowed")
        seen.add(m.get("Target"))
    if len(seen) != len(CFG["volumes"]):
        raise Denied("duplicate volume mount")
    with lock:
        if active or existing_owned():
            raise Denied("another restore container is still running")
    forward = {
        "Image": CFG["image"],
        "Cmd": CFG["cmd"],
        "User": CFG["user"],
        "Labels": {LABEL: "1"},
        "NetworkDisabled": True,
        "HostConfig": {
            "NetworkMode": "none",
            "Mounts": [
                {"Type": "volume", "Source": m["Source"], "Target": m["Target"], "ReadOnly": True}
                for m in mounts
            ],
        },
    }
    path = "/containers/create" + (f"?name={name}" if name else "")
    return path, json.dumps(forward).encode()


def existing_owned():
    from urllib.parse import quote
    filters = json.dumps({"label": [f"{LABEL}=1"]})
    status, _, body, _ = docker_request("GET", "/containers/json?all=1&filters=" + quote(filters))
    return status == 200 and len(json.loads(body)) > 0


def route(method, target, body):
    """Return (docker_path_with_query, action) or raise Denied."""
    parts = urlsplit(target)
    path = unquote(parts.path)
    if "%" in path or ".." in path or "//" in path:
        raise Denied("invalid path")
    path = VERSION_PREFIX.sub("", path)
    query = parts.query

    if method == "POST" and path == "/containers/create":
        return ("create",) + check_create(query, body)

    m = re.match(r"^/containers/([^/]+)(?:/(start|wait|logs|json))?$", path)
    if m:
        cid, op = m.group(1), m.group(2)
        if not CONTAINER_ID.match(cid):
            raise Denied("invalid container id")
        if method == "DELETE" and op is None:
            check_query(query, {"force", "v"})
            return "rm", f"/containers/{cid}?force=1&v=1", cid
        if method == "POST" and op == "start":
            check_query(query, set())
            return "start", f"/containers/{cid}/start", cid
        if method == "POST" and op == "wait":
            q = check_query(query, {"condition"})
            cond = q.get("condition", "not-running")
            if cond not in ("not-running", "next-exit"):
                raise Denied("wait condition is not allowed")
            return "wait", f"/containers/{cid}/wait?condition={cond}", cid
        if method == "GET" and op == "logs":
            q = check_query(query, {"stdout", "stderr"})
            if q.get("stdout") not in ("1", "true") and q.get("stderr") not in ("1", "true"):
                raise Denied("logs need stdout or stderr")
            return "logs", f"/containers/{cid}/logs?stdout=1&stderr=1", cid
    raise Denied("endpoint is not allowed")


# ---------------------------------------------------------------- HTTP handling
def read_request(conn):
    conn.settimeout(15)
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(4096)
        if not chunk:
            return None
        data += chunk
        if len(data) > HEADER_LIMIT:
            raise Denied("request headers too large", "?", "?")
    head, _, rest = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    parts = lines[0].split(" ")
    seen = (parts[0].upper(), parts[1]) if len(parts) >= 2 else ("?", "?")
    if len(parts) != 3:
        raise Denied("malformed request line", *seen)
    headers = {}
    for line in lines[1:]:
        k, _, v = line.partition(":")
        headers[k.strip().lower()] = v.strip()
    if "transfer-encoding" in headers:
        raise Denied("transfer-encoding is not allowed", *seen)
    try:
        length = int(headers.get("content-length", "0"))
    except ValueError:
        raise Denied("invalid content-length", *seen)
    if length < 0 or length > CFG["max_request_bytes"]:
        raise Denied("request body too large", *seen)
    while len(rest) < length:
        chunk = conn.recv(4096)
        if not chunk:
            break
        rest += chunk
    return parts[0].upper(), parts[1], rest[:length]


def respond(conn, status, message):
    body = json.dumps({"message": message}).encode()
    reason = {200: "OK", 400: "Bad Request", 403: "Forbidden", 500: "Internal Server Error"}[status]
    conn.sendall(f"HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\n"
                 f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)


def audit_path(target):
    parts = urlsplit(target)
    path = VERSION_PREFIX.sub("", unquote(parts.path))
    return (path + ("?" + parts.query if parts.query else ""))[:200]


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        conn = self.request
        method, target = "?", "?"
        try:
            req = read_request(conn)
            if req is None:
                return
            method, target, body = req
            self.process(conn, method, target, body)
        except Denied as exc:
            if exc.method is not None:
                method, target = exc.method, exc.target
            self.deny(conn, method, target, str(exc))
        except Exception as exc:  # fail closed
            self.deny(conn, method, target, f"proxy error: {type(exc).__name__}")

    def deny(self, conn, method, target, reason):
        if not any(c.isalpha() for c in method):
            method = "UNKNOWN"
        path = audit_path(target) if target.startswith("/") else "unknown"
        try:
            audit(False, method, path or "unknown", reason)
        except Exception as exc:
            log(f"audit failed, request refused: {exc}")
        log(f"deny {method} {path}: {reason}")
        try:
            respond(conn, 403, f"denied by socket proxy: {reason}")
        except OSError:
            pass

    def process(self, conn, method, target, body):
        try:
            action, path, payload = route(method, target, body)
        except Denied as exc:
            if exc.method is not None:
                method, target = exc.method, exc.target
            self.deny(conn, method, target, str(exc))
            return

        if action != "create":
            cid = payload
            if owned(cid) is None:
                self.deny(conn, method, target, "container was not created by the proxy")
                return

        try:
            audit(True, method, audit_path(target), "")
        except Exception as exc:
            log(f"audit failed, request refused: {exc}")
            respond(conn, 403, "denied by socket proxy: audit unavailable")
            return

        if action == "create":
            with lock:
                if active or existing_owned():
                    self.deny(conn, method, target, "another restore container is still running")
                    return
                status, _, resp_body, raw = docker_request("POST", path, payload)
                if status == 201:
                    cid = json.loads(resp_body)["Id"]
                    active[cid] = time.monotonic()
            conn.sendall(raw)
            log(f"allow {method} {audit_path(target)} -> {status}")
            return

        cid = payload
        if action == "rm":
            with lock:
                status, _, _, raw = docker_request("DELETE", path)
                active.pop(cid, None)
                for other in list(active):
                    if owned(other) is None:
                        active.pop(other, None)
            conn.sendall(raw)
        elif action == "wait":
            timeout = CFG["container_timeout_seconds"] + 10
            try:
                raw = docker_raw(f"POST {path} HTTP/1.1\r\nHost: docker\r\nConnection: close\r\nContent-Length: 0\r\n\r\n".encode(), timeout)
                conn.sendall(raw)
            except (socket.timeout, OSError):
                with lock:
                    remove_container(cid)
                respond(conn, 500, "wait timed out, container removed")
        else:
            _, _, _, raw = docker_request("POST" if action == "start" else "GET", path)
            conn.sendall(raw)
        log(f"allow {method} {audit_path(target)}")


class Server(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


def main():
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        probe.connect(DOCKER_SOCK)
    except OSError as exc:
        log(f"cannot open {DOCKER_SOCK}: {exc}")
    finally:
        probe.close()
    if os.path.exists(LISTEN_SOCK):
        os.unlink(LISTEN_SOCK)
    cleanup_leftovers()
    server = Server(LISTEN_SOCK, Handler)
    os.chown(LISTEN_SOCK, 0, CLIENT_GID)
    os.chmod(LISTEN_SOCK, 0o660)
    threading.Thread(target=reaper, daemon=True).start()

    def stop(*_):
        with lock:
            for cid in list(active):
                remove_container(cid)
        os._exit(0)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    log(f"socket proxy listening on {LISTEN_SOCK}")
    server.serve_forever()


if __name__ == "__main__":
    sys.exit(main())
