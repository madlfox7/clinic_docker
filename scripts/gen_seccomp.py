#!/usr/bin/env python3
"""Generate minimal seccomp profiles for proxy, api, backup and socket_proxy.

    python3 scripts/gen_seccomp.py            record a full run and write seccomp/<service>.json
    python3 scripts/gen_seccomp.py --compare  compare the profiles with the default Docker profile

Recording uses a small BPF program on the kernel tracepoint raw_syscalls:sys_enter.
It stores every (cgroup id, syscall number, process name) triple, so all processes
of a container are covered: the main process, its children, healthcheck execs and
shutdown. Syscalls that runc makes only while creating the container, before the
seccomp filter is installed, are left out of the profiles.
Profiles use defaultAction SCMP_ACT_KILL_PROCESS: a blocked syscall kills the process.
The BPF part needs root and runs through sudo when the script is not root.
Environment: COMPOSE (default "docker compose"), PYTHON, SECCOMP_HEALTH_WAIT (seconds, default 45).
"""
import ctypes
import json
import os
import platform
import shlex
import signal
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROFILE_DIR = ROOT / "seccomp"
DEFAULT_PROFILE = PROFILE_DIR / "docker-default.json"
SERVICES = ("proxy", "api", "backup", "socket_proxy")
COMPOSE_TEXT = os.environ.get("COMPOSE", "docker compose")
COMPOSE = shlex.split(COMPOSE_TEXT)
DOCKER = COMPOSE[:COMPOSE.index("compose")] if "compose" in COMPOSE else ["docker"]
PYTHON = os.environ.get("PYTHON", "python3")
HEALTH_WAIT = int(os.environ.get("SECCOMP_HEALTH_WAIT", "45"))
ROLES = ("pat@clinic.local", "doc@clinic.local", "reg@clinic.local", "admin@clinic.local")
ROLE_PAGES = ("/", "/me", "/doctors", "/appointments", "/admin", "/admin/audit")
STATIC_FILES = ("/static/vendor/bootstrap/bootstrap.min.css", "/static/vendor/bootstrap/bootstrap.bundle.min.js",
                "/static/app.css")


def say(text):
    print(text, flush=True)


def run(cmd, **kwargs):
    return subprocess.run(cmd, **kwargs)


RECORD_FILES = []


def compose_words(files=None):
    """COMPOSE plus -f for docker-compose.override.yml (if present) and the given files."""
    files = RECORD_FILES if files is None else files
    words = list(COMPOSE)
    if files:
        override = ROOT / "docker-compose.override.yml"
        words += ["-f", "docker-compose.yml"]
        if override.exists():
            words += ["-f", str(override)]
        for f in files:
            words += ["-f", str(f)]
    return words


def compose_text():
    return " ".join(shlex.quote(w) for w in compose_words())


def compose(*args, **kwargs):
    return run(compose_words() + list(args), cwd=ROOT, **kwargs)


def output(cmd):
    done = run(cmd, cwd=ROOT, stdout=subprocess.PIPE, text=True)
    return done.stdout.strip() if done.returncode == 0 else ""


# ---------------------------------------------------------------- BPF recorder

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long


def bpf(cmd, attr):
    buf = ctypes.create_string_buffer(bytes(attr), len(attr))
    rc = libc.syscall(321, cmd, buf, len(attr))
    if rc < 0:
        err = ctypes.get_errno()
        raise OSError(err, f"bpf command {cmd}: {os.strerror(err)}")
    return rc


def insn(code, dst, src, off, imm):
    return struct.pack("=BBhi", code, (src << 4) | dst, off, imm)


def recorder(out_path):
    """Root part: count (cgroup id, syscall, process name) triples until SIGTERM, then dump the map."""
    attr = struct.pack("=IIII", 1, 32, 8, 65536) + bytes(128)  # BPF_MAP_TYPE_HASH
    mapfd = bpf(0, attr)
    # key at fp-32: cgroup id (u64), syscall number (u64), process name (16 bytes); value: counter at fp-40
    prog = b"".join([
        insn(0xbf, 6, 1, 0, 0),                       # r6 = ctx
        insn(0xb7, 1, 0, 0, 0),
        insn(0x7b, 10, 1, -32, 0),
        insn(0x7b, 10, 1, -24, 0),
        insn(0x7b, 10, 1, -16, 0),
        insn(0x7b, 10, 1, -8, 0),
        insn(0x85, 0, 0, 0, 80),                      # r0 = bpf_get_current_cgroup_id()
        insn(0x7b, 10, 0, -32, 0),
        insn(0x79, 1, 6, 8, 0),                       # r1 = syscall id from the tracepoint context
        insn(0x7b, 10, 1, -24, 0),
        insn(0xbf, 1, 10, 0, 0), insn(0x07, 1, 0, 0, -16),
        insn(0xb7, 2, 0, 0, 16),
        insn(0x85, 0, 0, 0, 16),                      # bpf_get_current_comm()
        insn(0x18, 1, 1, 0, mapfd), insn(0, 0, 0, 0, 0),
        insn(0xbf, 2, 10, 0, 0), insn(0x07, 2, 0, 0, -32),
        insn(0x85, 0, 0, 0, 1),                       # map_lookup_elem
        insn(0x55, 0, 0, 4, 0),                       # if r0 != 0 goto found
        insn(0xb7, 1, 0, 0, 1),
        insn(0x7b, 10, 1, -40, 0),
        insn(0xb7, 0, 0, 0, 0),
        insn(0x05, 0, 0, 3, 0),                       # goto update
        insn(0x79, 1, 0, 0, 0),                       # found: r1 = *value
        insn(0x07, 1, 0, 0, 1),
        insn(0x7b, 10, 1, -40, 0),
        insn(0xb7, 0, 0, 0, 0),
        insn(0x18, 1, 1, 0, mapfd), insn(0, 0, 0, 0, 0),
        insn(0xbf, 2, 10, 0, 0), insn(0x07, 2, 0, 0, -32),
        insn(0xbf, 3, 10, 0, 0), insn(0x07, 3, 0, 0, -40),
        insn(0xb7, 4, 0, 0, 0),
        insn(0x85, 0, 0, 0, 2),                       # map_update_elem
        insn(0xb7, 0, 0, 0, 0),
        insn(0x95, 0, 0, 0, 0),
    ])
    log = ctypes.create_string_buffer(65536)
    lic = ctypes.create_string_buffer(b"GPL")
    progbuf = ctypes.create_string_buffer(prog, len(prog))
    pattr = struct.pack("=IIQQIIQ", 5, len(prog) // 8, ctypes.addressof(progbuf),
                        ctypes.addressof(lic), 1, 65536, ctypes.addressof(log)) + bytes(128)
    try:
        progfd = bpf(5, pattr)  # BPF_PROG_TYPE_TRACEPOINT
    except OSError:
        sys.stderr.write(log.value.decode(errors="replace"))
        raise

    tp_id = None
    for base in ("/sys/kernel/tracing", "/sys/kernel/debug/tracing"):
        path = Path(base) / "events/raw_syscalls/sys_enter/id"
        if path.exists():
            tp_id = int(path.read_text())
            break
    if tp_id is None:
        sys.exit("tracepoint raw_syscalls:sys_enter not found (tracefs not mounted?)")
    pe = bytearray(128)
    struct.pack_into("=II", pe, 0, 2, 128)  # PERF_TYPE_TRACEPOINT
    struct.pack_into("=Q", pe, 8, tp_id)
    struct.pack_into("=Q", pe, 16, 1)
    struct.pack_into("=Q", pe, 40, 1)  # disabled until attached
    pfd = libc.syscall(298, ctypes.create_string_buffer(bytes(pe), 128), -1, 0, -1, 8)
    if pfd < 0:
        err = ctypes.get_errno()
        sys.exit(f"perf_event_open: {os.strerror(err)}")
    if libc.ioctl(pfd, 0x40042408, progfd) < 0 or libc.ioctl(pfd, 0x2400, 0) < 0:
        err = ctypes.get_errno()
        sys.exit(f"attaching the BPF program: {os.strerror(err)}")

    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    signal.signal(signal.SIGINT, lambda *_: stop.append(1))
    print("ready", flush=True)
    while not stop:
        time.sleep(0.2)
    libc.ioctl(pfd, 0x2401, 0)

    key = ctypes.create_string_buffer(32)
    nxt = ctypes.create_string_buffer(32)
    val = ctypes.create_string_buffer(8)
    lines = []
    have = False
    while True:
        a = struct.pack("=I", mapfd) + bytes(4) + struct.pack(
            "=QQ", ctypes.addressof(key) if have else 0, ctypes.addressof(nxt)) + bytes(64)
        try:
            bpf(4, a)  # BPF_MAP_GET_NEXT_KEY
        except OSError:
            break
        ctypes.memmove(key, nxt.raw, 32)
        have = True
        a = struct.pack("=I", mapfd) + bytes(4) + struct.pack(
            "=QQ", ctypes.addressof(key), ctypes.addressof(val)) + bytes(64)
        bpf(1, a)  # BPF_MAP_LOOKUP_ELEM
        cg, nr = struct.unpack("=QQ", key.raw[:16])
        comm = key.raw[16:32].split(b"\0")[0].decode(errors="replace").replace(" ", "_") or "-"
        lines.append(f"{cg} {nr} {comm} {struct.unpack('=Q', val.raw)[0]}")
    Path(out_path).write_text("\n".join(lines) + "\n")
    os.chmod(out_path, 0o644)


class Recorder:
    def __init__(self, tmp):
        self.out = Path(tmp) / "syscalls.txt"
        self.out.write_text("")
        os.chmod(self.out, 0o666)
        cmd = [sys.executable, str(Path(__file__).resolve()), "--record", str(self.out)]
        if os.geteuid() != 0:
            cmd = ["sudo", "-n"] + cmd
        self.proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if self.proc.stdout.readline().strip() != "ready":
            _, err = self.proc.communicate()
            sys.exit(f"cannot start the syscall recorder (root and BPF are needed):\n{err}")

    def finish(self):
        self.proc.send_signal(signal.SIGTERM)
        _, err = self.proc.communicate(timeout=60)
        if self.proc.returncode != 0:
            sys.exit(f"syscall recorder failed:\n{err}")
        seen, by_service = set(), set()
        for line in self.out.read_text().splitlines():
            cg, nr, comm, _ = line.split()
            seen.add((int(cg), int(nr)))
            if not is_runtime(comm):
                by_service.add((int(cg), int(nr)))
        return seen, by_service


# ---------------------------------------------------------------- syscall names

def is_runtime(comm):
    """runc sets up the container before it installs the seccomp filter."""
    return comm.startswith("runc") or comm.startswith("memfd:runc")


# Used by runc only while creating the container, before the seccomp filter is installed.
RUNTIME_SETUP = {"keyctl", "pivot_root", "unshare", "mount", "umount2", "fsopen", "fsconfig", "fsmount",
                 "open_tree", "mount_setattr", "sethostname"}
# clone3 is also used by runc before the filter, but glibc uses it to start threads.
RUNTIME_SETUP_IF_UNUSED = {"clone3"}


def syscall_names():
    """{number: name} for the architecture of this machine, from the kernel headers."""
    machine = platform.machine()
    table = {}
    if machine == "x86_64":
        headers = ["/usr/include/x86_64-linux-gnu/asm/unistd_64.h", "/usr/include/asm/unistd_64.h"]
    elif machine in ("aarch64", "riscv64"):
        headers = ["/usr/include/asm-generic/unistd.h", "/usr/include/asm/unistd.h"]
    else:
        sys.exit(f"unsupported architecture {machine}; supported: x86_64, aarch64")
    text = ""
    for h in headers:
        if Path(h).exists():
            text = Path(h).read_text()
            break
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[0] == "#define" and parts[2].isdigit():
            name = parts[1]
            if name.startswith("__NR_"):
                table[int(parts[2])] = name[5:]
            elif name.startswith("__NR3264_"):  # arm64 64-bit name, e.g. fcntl
                table[int(parts[2])] = name[9:]
    if not table:
        sys.exit("kernel headers with syscall numbers not found (install linux-libc-dev)")
    return table


# ---------------------------------------------------------------- profile files

# Diagnostic commands such as id and ps; added where missing if the default profile allows them.
DIAGNOSTIC = {"api": ("getgroups",), "socket_proxy": ("wait4", "getgroups")}


def default_rules(name):
    """Rules of the default Docker profile for one syscall, without rules that need CAP_SYS_ADMIN."""
    rules = []
    for rule in json.loads(DEFAULT_PROFILE.read_text())["syscalls"]:
        if name in rule["names"] and "CAP_SYS_ADMIN" not in rule.get("includes", {}).get("caps", []):
            rule = dict(rule, names=[name])
            rule.pop("comment", None)
            rules.append(rule)
    return rules


def write_profile(service, names):
    default = allowed_names(json.loads(DEFAULT_PROFILE.read_text()))
    names = set(names) | {n for n in DIAGNOSTIC.get(service, ()) if n in default}
    rules = [{"names": sorted(names - {"clone", "clone3"}), "action": "SCMP_ACT_ALLOW"}]
    # clone and clone3 follow the default Docker profile: clone only without namespace flags,
    # clone3 returns ENOSYS so that glibc falls back to clone.
    if "clone" in names:
        rules += default_rules("clone")
    if "clone3" in names:
        rules += default_rules("clone3")
    profile = {
        "defaultAction": "SCMP_ACT_KILL_PROCESS",
        "archMap": json.loads(DEFAULT_PROFILE.read_text())["archMap"],
        "syscalls": rules,
    }
    path = PROFILE_DIR / f"{service}.json"
    path.write_text(json.dumps(profile, indent=2) + "\n")
    return path


def allowed_names(profile):
    names = set()
    for rule in profile["syscalls"]:
        if rule["action"] == "SCMP_ACT_ALLOW":
            names.update(rule["names"])
    return names


def rules_for(profile, name):
    """Rules that mention the syscall, without the names of other syscalls."""
    found = []
    for rule in profile["syscalls"]:
        if name in rule["names"]:
            rule = {k: v for k, v in rule.items() if k != "comment"}
            rule["names"] = [name]
            found.append(rule)
    return found


def compare():
    default_profile = json.loads(DEFAULT_PROFILE.read_text())
    default = allowed_names(default_profile)
    missing = False
    differ = False
    for service in SERVICES:
        path = PROFILE_DIR / f"{service}.json"
        if not path.exists():
            say(f"{service}: {path.relative_to(ROOT)} not found, run make seccomp first")
            missing = True
            continue
        ours = allowed_names(json.loads(path.read_text()))
        removed = sorted(default - ours)
        say(f"{service}: {len(ours)} allowed syscalls, default Docker profile allows {len(default)}, "
            f"removed {len(removed)}")
        say("  " + " ".join(removed))
        extra = sorted(ours - default)
        if extra:
            say("  WARNING: allowed here but not in the default Docker profile: " + " ".join(extra))
        else:
            say("  no syscalls beyond the default Docker profile")
        for name in ("clone", "clone3"):
            mine = rules_for(json.loads(path.read_text()), name)
            if not mine:
                continue
            if mine == default_rules(name):
                say(f"  {name}: rules match the default Docker profile")
            else:
                differ = True
                say(f"  WARNING: {name} rules differ from the default Docker profile: "
                    + json.dumps(mine))
    return 1 if missing or differ else 0


# ---------------------------------------------------------------- the recorded run

def service_cgroups(seen):
    """Remember the cgroup id of every container of the four services (also recreated ones)."""
    for service in SERVICES:
        ids = output(compose_words() + ["ps", "-a", "-q", service])
        for cid in ids.split():
            full = output(DOCKER + ["inspect", "-f", "{{.Id}}", cid])
            pid = output(DOCKER + ["inspect", "-f", "{{.State.Pid}}", cid])
            paths = []
            if pid and pid != "0":
                try:
                    rel = Path(f"/proc/{pid}/cgroup").read_text().strip().split(":")[-1]
                    paths.append(Path("/sys/fs/cgroup") / rel.lstrip("/"))
                except OSError:
                    pass
            paths.append(Path("/sys/fs/cgroup/docker") / full)
            for p in paths:
                try:
                    seen[service].add(p.stat().st_ino)
                    break
                except OSError:
                    continue


def wait_healthy(timeout=180):
    deadline = time.time() + timeout
    while time.time() < deadline:
        states = []
        for service in ("db", "api", "audit_anchor", "backup", "socket_proxy", "mailpit", "proxy"):
            cid = output(compose_words() + ["ps", "-q", service])
            states.append(output(DOCKER + ["inspect", "-f",
                                           "{{if .State.Health}}{{.State.Health.Status}}{{end}}", cid]) if cid else "")
        if all(s == "healthy" for s in states):
            return True
        time.sleep(2)
    return False


ROLE_SCRIPT = r'''
import http.client, http.cookies, socket, ssl, sys, urllib.parse
# The certificate is issued for localhost; connect to the proxy container but verify "localhost".
password = sys.stdin.readline().strip()
ctx = ssl.create_default_context(cafile="/tmp/seccomp-ca.crt")

class ProxyConnection(http.client.HTTPSConnection):
    def connect(self):
        sock = socket.create_connection(("proxy", 8443), timeout=10)
        self.sock = ctx.wrap_socket(sock, server_hostname="localhost")

def request(cookies, method, path, body=None):
    conn = ProxyConnection("localhost", 8443, timeout=10)
    headers = {"Host": "localhost:8450"}
    if cookies:
        headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
    if body is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    conn.request(method, path, body=body, headers=headers)
    r = conn.getresponse()
    r.read()
    for h in r.headers.get_all("Set-Cookie") or []:
        c = http.cookies.SimpleCookie(h)
        for k, v in c.items():
            if v.value:
                cookies[k] = v.value
            else:
                cookies.pop(k, None)
    conn.close()
    return r.status

for email in sys.argv[1:]:
    cookies = {}
    request(cookies, "GET", "/login")
    data = urllib.parse.urlencode({"email": email, "password": password})
    codes = [request(cookies, "POST", "/login", data)]
    logged = "session" in cookies
    for page in %s:
        codes.append(request(cookies, "GET", page))
    # Large static files: the api sends them with sendmsg, small pages do not use it.
    for page in %s:
        codes.append(request(cookies, "GET", page))
    request(cookies, "POST", "/logout", "")
    print(email.split("@")[0], "session" if logged else "NO SESSION", codes, flush=True)
''' % (ROLE_PAGES, STATIC_FILES)


def role_requests():
    """Log in through the proxy as every demo role and open a few pages."""
    password = (ROOT / "secrets" / "demo_password").read_text().strip()
    run(compose_words() + ["exec", "-T", "api", "sh", "-c", "cat > /tmp/seccomp-ca.crt"], cwd=ROOT,
        input=(ROOT / "secrets" / "tls" / "ca.crt").read_bytes(), stdout=subprocess.DEVNULL)
    cmd = compose_words() + ["exec", "-T", "api", "sh", "-c",
                     "python -c \"$0\" " + " ".join(ROLES),
                     ROLE_SCRIPT]
    done = run(cmd, cwd=ROOT, input=password.encode() + b"\n", stdout=subprocess.PIPE, text=False)
    compose("exec", "-T", "api", "rm", "-f", "/tmp/seccomp-ca.crt", stdout=subprocess.DEVNULL)
    say(done.stdout.decode(errors="replace").strip())
    return done.returncode == 0 and b"NO SESSION" not in done.stdout


def make(*targets):
    env = dict(os.environ, COMPOSE=compose_text())
    done = run(["make", "--no-print-directory", *targets], cwd=ROOT, env=env)
    return done.returncode == 0


class CgroupPoller:
    """Tests may restart or recreate containers; remember every cgroup they used."""

    def __init__(self, seen):
        self.seen = seen
        self.stop = False
        self.thread = None

    def start(self):
        import threading

        def loop():
            while not self.stop:
                service_cgroups(self.seen)
                time.sleep(1)
        self.thread = threading.Thread(target=loop, daemon=True)
        self.thread.start()

    def finish(self):
        self.stop = True
        if self.thread:
            self.thread.join()


def with_unconfined(text):
    """Add seccomp:unconfined for the four services to an override file text."""
    lines = text.splitlines()
    if not any(l.strip() == "services:" for l in lines):
        lines.append("services:")
    start = next(i for i, l in enumerate(lines) if l.strip() == "services:")
    for service in SERVICES:
        header = f"  {service}:"
        idx = next((i for i in range(start + 1, len(lines)) if l_eq(lines[i], header)), None)
        block = ["    security_opt:", "      - seccomp:unconfined"]
        if idx is None:
            lines += [header] + block
        else:
            lines[idx + 1:idx + 1] = block
    return "\n".join(lines) + "\n"


def l_eq(line, header):
    return line.rstrip() == header

def generate():
    ok = True
    with tempfile.TemporaryDirectory(prefix="seccomp-") as tmp:
        # During recording the four services run without a seccomp profile, so that
        # syscalls blocked by an older profile are seen too.
        say("building images")
        if compose("build").returncode != 0:
            return 1
        RECORD_FILES[:] = []
        compose("down", stdout=subprocess.DEVNULL)
        # make test and other commands call docker compose themselves, without record.yml.
        # Keep the four services unconfined through docker-compose.override.yml meanwhile.
        override = ROOT / "docker-compose.override.yml"
        override_before = override.read_bytes() if override.exists() else None
        override.write_text(with_unconfined("" if override_before is None else override_before.decode()))

        recorder = Recorder(tmp)
        seen = {s: set() for s in SERVICES}
        try:
            say("starting the stack")
            if not make("start"):
                ok = False
            if ok and not wait_healthy():
                say("services did not become healthy")
                ok = False
            service_cgroups(seen)
            if ok:
                say(f"waiting {HEALTH_WAIT}s for healthchecks")
                time.sleep(HEALTH_WAIT)
                say("requests through the proxy as every role")
                if not role_requests():
                    ok = False
                say("make test")
                poller = CgroupPoller(seen)
                poller.start()
                try:
                    if not make("test"):
                        say("warning: make test reported failures; the syscalls it used are still recorded")
                finally:
                    poller.finish()
                service_cgroups(seen)
                say("make backup")
                if not make("backup"):
                    ok = False
                say("make backup-verify")
                if not make("backup-verify"):
                    ok = False
                service_cgroups(seen)
                say(f"waiting {HEALTH_WAIT}s for healthchecks")
                time.sleep(HEALTH_WAIT)
        finally:
            service_cgroups(seen)
            say("stopping the stack")
            compose("stop", )
            time.sleep(2)
            pairs, service_pairs = recorder.finish()

        if override_before is None:
            override.unlink(missing_ok=True)
        else:
            override.write_bytes(override_before)

        # Leave containers of the normal configuration for the next start.
        compose("rm", "-f", stdout=subprocess.DEVNULL)

    if not ok:
        say("the recorded run had errors; profiles were not written")
        return 1
    table = syscall_names()
    PROFILE_DIR.mkdir(exist_ok=True)
    for service in SERVICES:
        numbers = {nr for cg, nr in pairs if cg in seen[service]}
        if not numbers or not seen[service]:
            say(f"{service}: no syscalls recorded")
            return 1
        unknown = sorted(n for n in numbers if n not in table)
        if unknown:
            say(f"{service}: unknown syscall numbers {unknown}; profiles were not written")
            return 1
        names = {table[n] for n in numbers}
        used = {table[n] for cg, n in service_pairs if cg in seen[service] and n in table}
        drop = (names & RUNTIME_SETUP) | ((names & RUNTIME_SETUP_IF_UNUSED) - used)
        names -= drop
        if drop:
            say(f"{service}: left out runtime setup syscalls: {' '.join(sorted(drop))}")
        path = write_profile(service, names)
        say(f"{path.relative_to(ROOT)}: {len(names)} syscalls")
    say("done; start the stack again with make start to apply the profiles")
    return 0


def main(argv):
    if argv[:1] == ["--record"] and len(argv) == 2:
        recorder(argv[1])
        return 0
    if argv == ["--compare"]:
        return compare()
    if argv:
        print(__doc__)
        return 2
    return generate()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
