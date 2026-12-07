#!/usr/bin/env python3
"""Stack lifecycle; the Makefile only gives short names to some of these.

    python3 scripts/stack.py start|restart|stop|clean|reset|fclean|logs|ps
    python3 scripts/stack.py audit-verify|tls-check|test|ngrok on|ngrok off

Settings come from the environment (make passes its command-line ones):
COMPOSE, PYTHON, CONFIRM, RETIRE_FORCE, VERIFY_ARGS, TEST_*, PYTEST_ARGS.
The docker command for volume inspect/rm is the part of COMPOSE before
"compose"; DOCKER from the environment is ignored. Only reset and fclean delete data.
"""
import json
import os
import re
import shlex
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

COMPOSE_TEXT = os.environ.get("COMPOSE", "docker compose")
COMPOSE = shlex.split(COMPOSE_TEXT)
PYTHON = os.environ.get("PYTHON", "python3")
MAKE = os.environ.get("MAKE", "make")
CONFIRM = os.environ.get("CONFIRM", "")
RETIRE_FORCE = os.environ.get("RETIRE_FORCE", "")
VERIFY_ARGS = os.environ.get("VERIFY_ARGS", "")
TEST_BASE = os.environ.get("TEST_BASE", "https://localhost:8450")
TEST_CA = os.environ.get("TEST_CA", "secrets/tls/ca.crt")
TEST_MAILPIT = os.environ.get("TEST_MAILPIT", "http://127.0.0.1:8025")
TEST_PROJECT = os.environ.get("TEST_PROJECT", "")
TEST_FILES = os.environ.get("TEST_FILES", " ".join([
    "tests/test_stage4.py", "tests/test_rls_boundary.py", "tests/test_secrets.py",
    "tests/test_field_encryption.py", "tests/test_ui_security.py", "tests/test_ui_fixes.py",
    "tests/test_audit_fixes.py", "tests/test_session.py", "tests/test_network.py",
    "tests/test_r2_fixes.py", "tests/test_ux_filters.py", "tests/test_hardening.py",
    "tests/test_polish.py", "tests/test_tls.py", "tests/test_ngrok_demo.py", "tests/test_audit_chain.py",
    "tests/test_audit_status_ui.py", "tests/test_audit_view.py", "tests/test_audit_errors.py",
]))
PYTEST_ARGS = os.environ.get("PYTEST_ARGS", "-q")

# Anonymous volumes have 64-hex names; nothing else is ever removed by name.
ANON_VOLUME = re.compile(r"[0-9a-f]{64}")


class Stop(Exception):
    """Stop with an exit code (1 by default); the message is already printed."""

    def __init__(self, code=1):
        super().__init__(code)
        self.code = code


def child_failed(done):
    """Stop with the child's own exit code (verify_audit uses 1, 2 and 3)."""
    code = done.returncode
    raise Stop(code if code > 0 else 128 - code if code < 0 else 1)


def docker_prefix(words):
    """The words of COMPOSE before "compose"; empty if there is no such word or it is first."""
    if "compose" not in words:
        return []
    return words[:words.index("compose")]


DOCKER = docker_prefix(COMPOSE)


def say(text):
    print(text, flush=True)


def err(text):
    print(text, file=sys.stderr, flush=True)


def show(cmd):
    return " ".join(cmd)


def run(cmd, **kwargs):
    """subprocess.run with an argument list; a missing or unrunnable program stops everything."""
    try:
        return subprocess.run(cmd, **kwargs)
    except OSError as exc:
        err(f"cannot run {cmd[0]}: {exc.strerror or exc}. Nothing more was done.")
        raise Stop from exc


def compose(*args, **kwargs):
    return run(COMPOSE + list(args), **kwargs)


def docker(*args, **kwargs):
    return run(DOCKER + list(args), **kwargs)


def need_docker(fail):
    if not DOCKER:
        err(f"cannot derive the docker command from COMPOSE='{COMPOSE_TEXT}' (no 'compose' word); "
            "COMPOSE has to contain the word compose. Nothing was changed.")
        fail()


def compose_json():
    """compose config --format json, parsed; None if it fails."""
    done = compose("config", "--format", "json", stdout=subprocess.PIPE)
    if done.returncode != 0:
        return None
    try:
        return json.loads(done.stdout)
    except ValueError:
        return None


def inspect_volume(name):
    """(rc, stderr) of docker volume inspect; stdout is dropped."""
    done = docker("volume", "inspect", name, stdout=subprocess.DEVNULL,
                  stderr=subprocess.PIPE, text=True)
    return done.returncode, done.stderr


def print_inspect_error(name, rc, stderr):
    err(f"cannot tell whether the volume {name} exists: {show(DOCKER)} volume inspect failed (rc={rc}):")
    for line in stderr.splitlines()[:3]:
        err("    " + line)


def no_such_volume(stderr):
    return "no such volume" in stderr.lower()


def ensure_anchor_volume(fail):
    """External anchor volume: down -v keeps it. Created only on "no such volume"."""
    need_docker(fail)
    config = compose_json()
    name = (((config or {}).get("volumes") or {}).get("audit_anchors") or {}).get("name") or ""
    if not name:
        err(f"cannot find the name of the audit anchor volume (audit_anchors) in '{COMPOSE_TEXT} config'.")
        fail()
    rc, stderr = inspect_volume(name)
    if rc != 0:
        if not no_such_volume(stderr):
            print_inspect_error(name, rc, stderr)
            fail()
        say(f"{show(DOCKER)} volume create --label clinic.audit=keep {name}   (audit anchors and chain registry)")
        if docker("volume", "create", "--label", "clinic.audit=keep", name,
                  stdout=subprocess.DEVNULL).returncode != 0:
            fail()
        if Path("audit_anchors/chains.log").is_file():
            err(f"warning ./audit_anchors holds anchors of an older version (bind mount); the new volume {name} is empty.")
            err("        Copy them into the volume (README, \"Audit anchors in a Docker volume\") before the stand writes there,")
            err("        or audit_anchor reports registry_missing. ./audit_anchors is left as it is.")
    return name


def project_anon_volumes():
    """Anonymous volumes of this project's containers; down -v misses them after a recreate.

    Runs before anything is stopped: a failed ps stops here, a failed inspect only warns.
    """
    names = set()
    ps = compose("ps", "-aq", stdout=subprocess.PIPE, text=True)
    if ps.returncode != 0:
        err(f"cannot list the containers: {COMPOSE_TEXT} ps -aq failed (rc={ps.returncode}). Nothing was changed.")
        raise Stop
    for container in ps.stdout.split():
        done = docker("inspect", "-f", '{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}} {{end}}{{end}}',
                      container, stdout=subprocess.PIPE, text=True)
        if done.returncode != 0:
            err(f"warning {show(DOCKER)} inspect {container} failed (rc={done.returncode}); "
                "its anonymous volumes are not in the list (the container may be gone).")
            continue
        names.update(v for v in done.stdout.split() if ANON_VOLUME.fullmatch(v))
    say(f"anonymous volumes to remove: {len(names)}")
    return sorted(names)


def check_retire_force():
    if RETIRE_FORCE == "yes" and CONFIRM != "yes":
        err("RETIRE_FORCE=yes needs CONFIRM=yes: nothing was changed.")
        raise Stop


def confirm_wipe(target):
    if CONFIRM == "yes":
        return
    say(f"WARNING: '{target}' deletes the database volume of '{COMPOSE_TEXT}'. All data will be lost.")
    print("Type yes to continue: ", end="", flush=True)
    answer = sys.stdin.readline().strip(" \t\n")
    if answer != "yes":
        say("Aborted: nothing was changed.")
        raise Stop


def wipe_stack(down_args):
    """Stop proxy/api, check the anchor volume, close the chain (anchor.py --retire), then down -v.

    Any docker error before down -v stops here; nothing is deleted then.
    """
    def stopped():
        err(f"  proxy and api are stopped; {MAKE} start COMPOSE='{COMPOSE_TEXT}' brings the stand back.")

    def fail():
        err("  The audit chain was not closed, nothing was deleted.")
        stopped()
        raise Stop

    def no_start():
        raise Stop

    need_docker(no_start)
    anon = project_anon_volumes()
    force = ["--force"] if RETIRE_FORCE == "yes" else []

    say(f"{COMPOSE_TEXT} stop proxy api")
    if compose("stop", "proxy", "api").returncode != 0:
        raise Stop
    config = compose_json()
    if config is None:
        stopped()
        raise Stop
    db_volume = ((config.get("volumes") or {}).get("db_data") or {}).get("name")
    if not db_volume and not config.get("name"):
        stopped()
        raise Stop
    db_volume = db_volume or f"{config['name']}_db_data"

    anchor_volume = ensure_anchor_volume(fail)
    if anchor_volume in anon:
        err(f"the anchor volume {anchor_volume} is in the list of anonymous volumes; refusing to go on.")
        fail()

    say(f"{COMPOSE_TEXT} run --rm --no-deps -T audit_anchor python anchor.py --check-dir")
    if compose("run", "--rm", "--no-deps", "-T", "audit_anchor", "python", "anchor.py", "--check-dir").returncode != 0:
        err(f"the anchor volume {anchor_volume} is not 700 / uid 10002; the audit chain was not closed, nothing was deleted.")
        stopped()
        raise Stop

    running = compose("ps", "--status", "running", "-q", "audit_anchor",
                      stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    if running.stdout.strip():
        db_state = "running"
    else:
        rc, stderr = inspect_volume(db_volume)
        if rc == 0:
            db_state = "volume"
        elif no_such_volume(stderr):
            db_state = "none"
        else:
            print_inspect_error(db_volume, rc, stderr)
            err(f"  The audit chain was not closed, nothing was deleted. Check DOCKER='{show(DOCKER)}' (the same access as COMPOSE).")
            stopped()
            raise Stop

    offline = ["run", "--rm", "--no-deps", "audit_anchor", "python", "anchor.py", "--retire", "--offline"]
    if db_state == "running":
        cmd = ["exec", "-T", "audit_anchor", "python", "anchor.py", "--retire"] + force
        say(f"{COMPOSE_TEXT} exec -T audit_anchor python anchor.py --retire {show(force)}")
        if compose(*cmd).returncode != 0:
            err("retire failed: the audit chain was not closed, nothing was deleted.")
            stopped()
            raise Stop
    elif db_state == "volume":
        cmd = ["run", "--rm", "audit_anchor", "python", "anchor.py", "--retire"] + force
        say(f"{COMPOSE_TEXT} run --rm audit_anchor python anchor.py --retire {show(force)}")
        if compose(*cmd).returncode != 0:
            if not force:
                err("retire failed: the audit chain was not closed, nothing was deleted.")
                err("  RETIRE_FORCE=yes CONFIRM=yes closes it anyway (offline, forced) if the database cannot start.")
                stopped()
                raise Stop
            say(f"RETIRE_FORCE=yes -> offline forced: {COMPOSE_TEXT} {show(offline)}")
            if compose(*offline).returncode != 0:
                err("offline retire failed: nothing was deleted.")
                stopped()
                raise Stop
    else:
        say(f"no volume {db_volume}: {COMPOSE_TEXT} {show(offline)}")
        if compose(*offline).returncode != 0:
            err("offline retire failed: nothing was deleted.")
            stopped()
            raise Stop

    # Deleting starts here, only after the chain was closed.
    say(" ".join([COMPOSE_TEXT, "down", "-v"] + down_args))
    if compose("down", "-v", *down_args).returncode != 0:
        raise Stop
    for volume in anon:
        if not ANON_VOLUME.fullmatch(volume) or volume == anchor_volume:
            err(f"refusing to remove {volume}: not an anonymous volume.")
            raise Stop
        if docker("volume", "inspect", volume, stdout=subprocess.DEVNULL,
                  stderr=subprocess.DEVNULL).returncode == 0:
            say(f"{show(DOCKER)} volume rm {volume}")
            if docker("volume", "rm", volume, stdout=subprocess.DEVNULL).returncode != 0:
                raise Stop


def start_stack(up_args):
    """Shared start steps; reloads nginx if init_secrets.sh reissued the cert."""
    def fail():
        raise Stop

    say("cp -n .env.example .env")
    try:
        with open(".env.example", "rb") as src, open(".env", "xb") as dst:
            dst.write(src.read())
    except FileExistsError:
        pass
    except OSError as exc:
        err(f"cp: {exc.strerror or exc}")
        raise Stop from exc
    say("./scripts/init_secrets.sh")
    if run(["./scripts/init_secrets.sh"]).returncode != 0:
        raise Stop
    ensure_anchor_volume(fail)
    say(" ".join([COMPOSE_TEXT, "up"] + up_args))
    if compose("up", *up_args).returncode != 0:
        raise Stop
    marker = Path("secrets/tls/.leaf_reissued")
    if marker.exists():
        say(f"{COMPOSE_TEXT} exec -T proxy nginx -s reload   (new server certificate)")
        for _ in range(10):
            if compose("exec", "-T", "proxy", "nginx", "-s", "reload",
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
                marker.unlink(missing_ok=True)
                return
            time.sleep(1)
        err("warning the proxy did not reload; it may still serve the old certificate.")
        err(f"        Run: {COMPOSE_TEXT} exec proxy nginx -s reload  (or restart the proxy)")


def simple(*args):
    say(" ".join([COMPOSE_TEXT] + list(args)))
    done = compose(*args)
    if done.returncode != 0:
        child_failed(done)


def cmd_start():
    start_stack(["--build", "-d"])


def cmd_restart():
    simple("stop")
    try:
        start_stack(["-d", "--no-recreate", "--wait"])
    except Stop:
        err("restart: a service did not come up running/healthy (see: python3 scripts/stack.py ps; python3 scripts/stack.py logs; make audit-verify).")
        raise


def cmd_reset():
    check_retire_force()
    confirm_wipe("reset")
    wipe_stack([])
    start_stack(["--build", "-d"])


def cmd_fclean():
    check_retire_force()
    confirm_wipe("fclean")
    wipe_stack(["--rmi", "local", "--remove-orphans"])


def cmd_audit_verify():
    simple("exec", "-T", "audit_anchor", "python", "verify_audit.py", *shlex.split(VERIFY_ARGS))


def cmd_tls_check():
    say(f"{COMPOSE_TEXT} config --format json | {PYTHON} scripts/tls_compose_env.py")
    config = compose("config", "--format", "json", stdout=subprocess.PIPE)
    if config.returncode != 0:
        raise Stop
    done = run([PYTHON, "scripts/tls_compose_env.py"], input=config.stdout)
    if done.returncode != 0:
        child_failed(done)


def cmd_test():
    env = dict(os.environ, CLINIC_TEST_BASE=TEST_BASE, CLINIC_MAILPIT=TEST_MAILPIT, SSL_CERT_FILE=TEST_CA)
    shown = f"CLINIC_TEST_BASE={TEST_BASE} CLINIC_MAILPIT={TEST_MAILPIT} SSL_CERT_FILE={TEST_CA}"
    if TEST_PROJECT:
        env["COMPOSE_PROJECT_NAME"] = TEST_PROJECT
        shown = f"COMPOSE_PROJECT_NAME={TEST_PROJECT} " + shown
    cmd = [PYTHON, "-m", "pytest"] + shlex.split(PYTEST_ARGS) + shlex.split(TEST_FILES)
    say(f"{shown} {show(cmd)}")
    done = run(cmd, env=env)
    if done.returncode != 0:
        child_failed(done)


def cmd_ngrok(mode):
    say(f'COMPOSE="{COMPOSE_TEXT}" MAKE="{MAKE}" PYTHON="{PYTHON}" ./scripts/ngrok_demo.sh {mode}')
    env = dict(os.environ, COMPOSE=COMPOSE_TEXT, MAKE=MAKE, PYTHON=PYTHON)
    done = run(["./scripts/ngrok_demo.sh", mode], env=env)
    if done.returncode != 0:
        child_failed(done)


COMMANDS = {
    "start": (cmd_start, "create .env and secrets if missing, build and start; data is kept"),
    "stop": (lambda: simple("stop"), "stop the containers"),
    "restart": (cmd_restart, "stop, then start the same containers and wait until healthy (no rebuild)"),
    "clean": (lambda: simple("down"), "remove containers and networks; data is kept"),
    "reset": (cmd_reset, "WIPES THE DATABASE: closes the audit chain, down -v, then start (asks; CONFIRM=yes skips)"),
    "fclean": (cmd_fclean, "WIPES THE DATABASE: like reset, plus --rmi local --remove-orphans, no start"),
    "logs": (lambda: simple("logs", "-f"), "follow the logs of all services"),
    "ps": (lambda: simple("ps"), "list the containers"),
    "audit-verify": (cmd_audit_verify, "check the audit hash chain, anchors and registry (VERIFY_ARGS=--strict)"),
    "tls-check": (cmd_tls_check, "check the proxy certificate and ports as Compose will use them"),
    "test": (cmd_test, "run the test suite (TEST_BASE, TEST_CA, TEST_MAILPIT, TEST_PROJECT, PYTEST_ARGS)"),
    "ngrok": (None, "ngrok on: public demo in tunnel mode; ngrok off: back to the .env address"),
}


def usage():
    lines = ["usage: python3 scripts/stack.py <command>", ""]
    lines += [f"  {name:<13}{text}" for name, (_, text) in COMMANDS.items()]
    lines += ["", "  RETIRE_FORCE=yes with CONFIRM=yes: reset/fclean even if the audit chain is broken (logged as forced)"]
    return "\n".join(lines)


def main(argv):
    if not argv or argv[0] in ("-h", "--help", "help"):
        say(usage())
        return 0
    name, rest = argv[0], argv[1:]
    if name not in COMMANDS:
        err(f"unknown command: {name}\n\n{usage()}")
        return 2
    if name == "ngrok":
        if rest not in (["on"], ["off"]):
            err("usage: python3 scripts/stack.py ngrok on|off")
            return 2
        action = lambda: cmd_ngrok(rest[0])
    elif rest:
        err(f"{name} takes no arguments")
        return 2
    else:
        action = COMMANDS[name][0]
    os.chdir(ROOT)
    try:
        action()
    except Stop as stop:
        return stop.code
    except KeyboardInterrupt:
        err("Interrupted.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
