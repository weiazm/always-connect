#!/usr/bin/env python3
"""Run a signed AlwaysConnect candidate in a disposable Tart guest."""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager, nullcontext, suppress
from functools import lru_cache
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import secrets
import select
import shlex
import shutil
import signal
import socket
import socketserver
import subprocess
import sys
import tempfile
from threading import Thread
import time
import traceback
import uuid

sys.dont_write_bytecode = True

import batch
import candidate_pool
import host_connectivity
import host_load
import regression_cli
import regression_guest
import scheduled
from console import Console, endpoint, menu_button
import lifecycle_cases
import startup_cases
import protection_cases
import cli_extra_cases
import service_cases
import release_recovery_cases
import dns_picker_cases
import sharing_cases
import connected_cases
import chaos_cases
import env_time_soak_cases
import cisco_import_cases
import display
import usernet
import security_cases
import proxy_input_cases
import quality_system_cases
import quality_ui_cases
import ui_flow_cases
import ui_front_cases
import ui_settings_cases
import no_real_mac_cases
import skywalk_cases


REPO = Path(__file__).resolve().parents[2]
WORK = REPO / ".local-build/virtualization"
TART = WORK / "tool-2.42.0/tart.app/Contents/MacOS/tart"
BASE = "alwaysconnect-base"
KEY = WORK / "guest-key"
OCR = WORK / "console-ocr"
OUTPUT = "/Volumes/My Shared Files/output"
FALLBACK_JOB = "system/com.alwaysconnect.app.network-fallback"
FALLBACK_FILE = "/Library/Application Support/AlwaysConnect/network-fallback/pending/deadline.json"
PROTECTION_ANCHOR = "com.apple/300.AlwaysConnect"
DNS_JOB = "com.alwaysconnect.vm-tests.dns"
# Right after the console login the first Ruby start can take longer than one dig.
DNS_PEER_START_SECONDS = 30
DNS_SWITCH_JOB = "com.alwaysconnect.vm-tests.dns-switch"
DNS_SWITCH_ADDRESS = "192.0.2.54"
DIRECT_ORIGIN_IP = "203.0.113.31"
# The direct origin counts connections for these (DIRECT_COUNTERS in fixtures.rb).
DIRECT_COUNTER_CASES = ("EGR-22", "PRX-22", "PRX-23", "PRX-24", "PRX-25", "CFG-13")
GUEST_PROBE_HOST = "example.org"
HOST_CONNECTIVITY_PROBE_URL = f"https://{GUEST_PROBE_HOST}/"
host_connectivity_probe = host_connectivity.default_probe
FIXTURE_CERTIFICATE_NAME = "AlwaysConnect VM fixture"
SYSTEM_KEYCHAIN = "/Library/Keychains/System.keychain"
FALLBACK_PROBE_HOST = "www.apple.com"
HYSTERIA_VAULT_CASES = ("HY-02", "HY-03", "HY-04", "HY-05", "HY-06", "TRJ-03", "UNI-02", "TUN-08", "SVC-07", "PRX-25", "PRX-27", "CFG-13")
OWN_TUN_CASES = {"OWN-TUN-01", "OWN-TUN-02"}
CSTP_KEY_CASES = (OWN_TUN_CASES | connected_cases.CASES | chaos_cases.CASES | env_time_soak_cases.CSTP_CASES
                  | no_real_mac_cases.TUNNEL_CASES
                  | {"OWN-02", "SEC-06", "CFG-12", "DNS-21", "DNS-23", "UI-02", "UI-04", "UI-05", "UI-07", "MIG-05", "MIG-06", "MIG-07"})
CSTP_GATEWAY_NAME = "vm-cstp.example"
CSTP_SECOND_NAME = "vm-cstp-b.example"
CSTP_KEYCHAIN_PASSWORD = "cstp-fixture"
CSTP_FIXTURE_PASSWORD = "synthetic-cstp-fixture"
CSTP_CLIENT_LABEL = "AlwaysConnect CSTP fixture client"
# Unambiguous lowercase letters only (no 0/o, 1/i/l, 2/z, 5/s, 6/g/q, 8/b) so
# macOS Vision OCR never misreads the temporary CSTP keychain stem in prompts.
CSTP_KEYCHAIN_ALPHABET = "acdefhkmnprtuvwxy"


def _new_cstp_keychain_stem():
    return "cstp-" + "".join(secrets.choice(CSTP_KEYCHAIN_ALPHABET) for _ in range(10))
GUI_KEYCHAIN_CASES = ("PRX-07", "CFG-07", *sorted(OWN_TUN_CASES))
ISOLATED_CASES = {"RCV-03", "IMM-09", "GEO-01", "GEO-02", "UNI-02", "DIAG-11",
                  "SEC-06", "SEC-09", "CFG-12", "DNS-21", "DNS-23", "UI-03",
                  "PRX-26", "PRX-27", "PRX-28"}
UI_DIAGNOSTIC_REPORTS = ("panel-diagnostics.txt", "settings-before-checkup-diagnostics.txt", "checkup-diagnostics.txt")
GRAPHICAL_UPDATE_CASES = {"GEO-01", "GEO-02", "UPD-01", "UPD-07"}
TEST_ENV_MARKER_PATH = "/Library/Application Support/AlwaysConnect-test-env"
TEST_ENV_MARKER_MAGIC = "alwaysconnect-test-env-v1\n"


@contextmanager
def test_env_marker(guest):
    """Create the root-owned test-env marker only for VM fixture update cases (DESIGN §149)."""
    depth = getattr(guest, "_test_env_marker_depth", 0)
    guest._test_env_marker_depth = depth + 1
    if depth == 0:
        # Use macOS system /usr/bin/ruby (always present without CLT; /usr/bin/python3
        # is an Xcode shim on a clean macOS 15 guest and exits 1).
        script = (
            "require 'fileutils'\n"
            "target = ARGV.fetch(0)\n"
            "magic = ARGV.fetch(1)\n"
            "dir = File.dirname(target)\n"
            "FileUtils.mkdir_p(dir)\n"
            "tmp = File.join(dir, \".ac-test-env-#{Process.pid}-#{rand(1_000_000)}\")\n"
            "begin\n"
            "  File.open(tmp, File::WRONLY | File::CREAT | File::EXCL, 0o644) { |f| f.write(magic); f.fsync }\n"
            "  File.chown(0, 0, tmp)\n"
            "  File.rename(tmp, target)\n"
            "rescue StandardError\n"
            "  File.unlink(tmp) rescue nil\n"
            "  raise\n"
            "end\n"
        )
        guest.root("/usr/bin/ruby", "-e", script, TEST_ENV_MARKER_PATH, TEST_ENV_MARKER_MAGIC)
    try:
        yield
    finally:
        guest._test_env_marker_depth = max(0, getattr(guest, "_test_env_marker_depth", 1) - 1)
        if guest._test_env_marker_depth == 0:
            with suppress(RuntimeError, OSError, subprocess.SubprocessError):
                guest.root("/bin/rm", "-f", TEST_ENV_MARKER_PATH)


class GuestNetworkUnavailable(RuntimeError):
    """The guest could not reach the HTTPS preflight through its userspace network."""


def _format_error_detail(error):
    """Summarize a host/guest command failure without leaking credentials."""
    if isinstance(error, subprocess.CalledProcessError):
        lines = [line.strip() for line in (error.stderr or "").splitlines() if line.strip()]
        tail = lines[-1][:160] if lines else ""
        # Strip any accidental secret values before logging to notes.
        if tail and any(tok in tail for tok in (CSTP_KEYCHAIN_PASSWORD, CSTP_FIXTURE_PASSWORD)):
            tail = ""
        return f"CalledProcessError (exit {error.returncode}: {tail})" if tail else f"CalledProcessError (exit {error.returncode})"
    if isinstance(error, subprocess.TimeoutExpired):
        return f"TimeoutExpired ({error.timeout}s)"
    text = str(error).strip().splitlines()
    return f"{type(error).__name__}: {text[0][:160]}" if text else type(error).__name__


def command(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, **kwargs)


def tart(*args, **kwargs):
    scoped = os.environ | {"TART_HOME": str(WORK / "store")}
    return command(TART, *args, env=scoped, **kwargs)


def source_sha():
    return command("git", "rev-parse", "HEAD", cwd=REPO, capture_output=True).stdout.strip()


def await_condition(seconds, message, predicate):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        answer = predicate()
        if answer:
            return answer
        time.sleep(0.5)
    raise RuntimeError(message)


def admin_access_prompt(text):
    """Recognize the administrator prompt macOS 27 shows for the App.

    macOS 27 asks "Allow administrator access for “AlwaysConnect”?" and no
    longer shows the reason the App supplies, so the wording cannot tell an
    install from a recovery. Callers match it only while their own request waits.
    """
    return ("allow administrator access for" in text and "enter your password to continue" in text
            and "alwaysconnect" in text)


def password():
    return hashlib.sha256(b"alwaysconnect-guest-account:" + KEY.read_bytes()).hexdigest()[:24]


class Guest:
    def __init__(self, name, console_log, ssh_port):
        self.name = name
        self.console_log = console_log
        # gvproxy forwards this host loopback port to the guest's SSH
        # (usernet.py); the guest has no address on any host interface.
        self.ssh_port = ssh_port
        # Each clone trusts its own first key: forwarded ports change every
        # run, and a rebuilt baseline must not trip over an older key.
        self.known_hosts = Path(console_log).with_name("known-hosts")
        self.address = None
        self.boot_session = None
        self.dns_fixture = None
        self.ssh_control = None
        self.vm_process = None
        self.vm_launch_spec = None
        self._graphical_uid = None
        self.mark_phase = lambda _phase: None
        # SHA-256 of the staged test certificate when a prepared image already trusts it.
        self.fixture_trusted = None
        candidate = (WORK / "current-candidate").read_text().strip()
        if not re.fullmatch(r"[0-9a-f]{40}-[0-9a-f]{10}", candidate):
            raise RuntimeError("Stage a valid guest candidate first")
        self.inputs = f"/Volumes/My Shared Files/input/{candidate}"
        self.runner = ("/usr/bin/ruby", f"{self.inputs}/scripts/vm-tests/guest.rb")
        self.cli = f"{self.inputs}/scripts/alwaysconnect"

    def connect(self, *, same_boot=False):
        self.close_shared_ssh()
        expected_boot = self.boot_session if same_boot else None
        last_observation = "SSH has not answered on the forwarded loopback port"
        console_submitted = False
        next_console_check = time.monotonic() + 12

        def confirmed(address):
            nonlocal last_observation
            self.address = address
            try:
                probe = command(*self.ssh_args("/usr/sbin/sysctl", "-n", "kern.hv_vmm_present", "kern.bootsessionuuid"),
                                capture_output=True, timeout=8)
            except subprocess.CalledProcessError as error:
                stderr = (error.stderr or "").lower()
                if "host key verification failed" in stderr:
                    last_observation = "SSH did not accept the clone's host key"
                elif "permission denied" in stderr:
                    last_observation = "SSH did not accept the dedicated guest key"
                elif "timed out" in stderr:
                    last_observation = "SSH timed out on the forwarded loopback port"
                else:
                    last_observation = f"SSH guest identity command exited {error.returncode}"
                return False
            except subprocess.TimeoutExpired:
                last_observation = "SSH guest identity check did not finish"
                return False
            fields = probe.stdout.split()
            if len(fields) != 2 or fields[0] != "1" or not re.fullmatch(r"[a-fA-F0-9-]{36}", fields[1]):
                raise RuntimeError("The guest identity check rejected this destination")
            if expected_boot is not None and fields[1] != expected_boot:
                return False
            self.boot_session = fields[1]
            return True

        def ready():
            nonlocal console_submitted, next_console_check
            if confirmed("127.0.0.1"):
                return True
            if not console_submitted and time.monotonic() >= next_console_check:
                next_console_check = time.monotonic() + 12
                # A stopped base can boot to its login screen before SSH
                # responds. Unlock only the named, disposable guest account.
                with suppress(OSError, RuntimeError, ValueError, subprocess.SubprocessError):
                    connection, secret = self.console()
                    with connection:
                        connection.settimeout(4)
                        console_submitted = self.unlock_screen(Console(connection, secret))
            return False

        try:
            await_condition(150, "The virtual machine did not pass its SSH identity check", ready)
        except RuntimeError as error:
            error.add_note(last_observation)
            raise
        reply = self.call("/bin/sh", "-c", '/bin/cat "$HOME/.alwaysconnect-test-guest"',
                          capture_output=True, timeout=10)
        if reply.stdout.strip() != "alwaysconnect-test-guest":
            raise RuntimeError("The guest preflight did not return its test marker")

    def ssh_args(self, *args, dedicated=False):
        control = (("-o", "ControlMaster=auto", "-o", "ControlPersist=60s",
                    "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
                    "-S", self.ssh_control)
                   if self.ssh_control and not dedicated else ())
        return ("/usr/bin/ssh", *control, "-i", str(KEY), "-o", "IdentitiesOnly=yes", "-o", "BatchMode=yes",
                "-o", "ConnectTimeout=12", "-o", "StrictHostKeyChecking=accept-new", "-o",
                f"UserKnownHostsFile={self.known_hosts}", "-o", "HostKeyAlias=alwaysconnect-test-guest",
                "-p", str(self.ssh_port), f"vmtest@{self.address}",
                shlex.join(args))

    @contextmanager
    def reuse_ssh(self):
        if self.ssh_control:
            yield
            return
        # The workspace can exceed the macOS Unix socket path limit. A
        # privately owned short directory keeps each clone's master distinct.
        with tempfile.TemporaryDirectory(prefix="ac-vm-ssh-", dir="/tmp") as directory:
            self.ssh_control = str(Path(directory) / "control")
            try:
                yield
            finally:
                self.close_shared_ssh()
                self.ssh_control = None

    def close_shared_ssh(self):
        if self.ssh_control and self.address and Path(self.ssh_control).exists():
            with suppress(OSError, subprocess.SubprocessError):
                subprocess.run(("/usr/bin/ssh", "-S", self.ssh_control, "-O", "exit",
                                f"vmtest@{self.address}"), stdin=subprocess.DEVNULL,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5, check=False)
        if self.ssh_control:
            with suppress(OSError):
                Path(self.ssh_control).unlink(missing_ok=True)

    def call(self, *args, **kwargs):
        return command(*self.ssh_args(*args), **kwargs)

    def root_args(self, *args, dedicated=False):
        return self.ssh_args("/usr/bin/sudo", "-S", "-p", "", *args, dedicated=dedicated)

    def root(self, *args, timeout=12):
        return command(*self.root_args(*args), input=password() + "\n", capture_output=True, timeout=timeout)

    def graphical_uid(self):
        if self._graphical_uid is not None:
            return self._graphical_uid
        uid = self.call("/usr/bin/id", "-u", capture_output=True, timeout=8).stdout.strip()
        if not uid.isdecimal() or int(uid) < 501:
            raise RuntimeError("Expected the dedicated graphical test account")
        self._graphical_uid = uid
        return uid

    def graphical_call(self, *args, timeout=12):
        return self.root("/bin/launchctl", "asuser", self.graphical_uid(),
                         "/usr/bin/sudo", "-u", "vmtest", "-H", *args, timeout=timeout)

    def open_app(self):
        """Open the App, waiting out macOS 27's refusal (-600) right after it quit."""
        def opened():
            try:
                # The first launch after a restart waits for a busy session.
                self.graphical_call("/usr/bin/open", "-g", "/Applications/AlwaysConnect.app", timeout=45)
            except subprocess.CalledProcessError as error:
                if "error -600" not in (error.stderr or ""):
                    raise
                return False
            return True

        await_condition(10, "LaunchServices kept refusing to open the guest App", opened)

    def login(self):
        submitted = False

        def ready():
            nonlocal submitted
            try:
                console_user = self.call("/usr/bin/stat", "-f", "%Su", "/dev/console",
                                         timeout=9, capture_output=True).stdout.strip()
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                return False
            if console_user == "vmtest":
                return True
            if submitted:
                return False
            connection, secret = self.console()
            with connection:
                screen = Console(connection, secret)
                # The login window draws unscaled: read its lower middle, enlarged.
                rows = screen.text(str(OCR), region=(0.3, 0.7, 0.4, 0.29))
                account = next((row for row in rows if row["text"] == "vmtest"), None)
                if account and console_user == "root":
                    screen.click(round(account["x"] * screen.width), round(account["y"] * screen.height))
                    screen.macro("<wait1s>" + password() + "<enter>")
                    submitted = True
            return False

        await_condition(35, "Could not start the guest graphical login session", ready)
        self.sharpen_display()

    def sharpen_display(self):
        """The same sharp screen in every session, whatever monitor the host has."""
        def sharp():
            # The window server is still settling right after the login and
            # may leave one call hanging; the next one is answered at once.
            try:
                reply = self.graphical_call(f"{self.inputs}/guest-display", *map(str, display.POINTS), timeout=6)
                self.display = json.loads(reply.stdout)
            except subprocess.CalledProcessError as error:
                self.display = {"exit": error.returncode, "output": (error.stdout or "")[-1500:], "error": (error.stderr or "")[-400:]}
            except (subprocess.TimeoutExpired, ValueError) as error:
                self.display = {"error": type(error).__name__}
            return self.display.get("now") == display.MODE

        self.display = None
        try:
            await_condition(45, "The guest did not take the sharp display mode", sharp)
        except RuntimeError as error:
            error.add_note(f"display: {json.dumps(self.display)}")
            raise

    def console(self):
        host, port, secret = endpoint(self.console_log)
        connection = socket.create_connection((host, port), timeout=10)
        return connection, secret

    def keep_awake(self):
        awake = ("/bin/sh", "-c", "/usr/bin/nohup /usr/bin/caffeinate -diu -t 1800 </dev/null >/dev/null 2>&1 &")
        try:
            self.call(*awake, timeout=10)
        except subprocess.CalledProcessError as error:
            # SSH can drop once right after the console login (exit 255).
            # A second caffeinate is harmless, so reset any dead master and start it again.
            if error.returncode != 255:
                raise
            self.close_shared_ssh()
            time.sleep(2)
            self.call(*awake, timeout=10)
        connection, secret = self.console()
        with connection:
            screen = Console(connection, secret)
            screen.macro("<shift-down><shift-up><wait1s>")
            self.unlock_screen(screen)

    def pause(self, seconds, *, cycles=1, awake_between=1.0):
        """Freeze the guest VM with SIGSTOP/SIGCONT to simulate lid-close or dark wake."""
        if self.vm_process is None or self.vm_process.poll() is not None:
            raise RuntimeError("Cannot pause a guest whose VM process is not running")
        seconds = float(seconds)
        awake_between = float(awake_between)
        if not (0.5 <= seconds <= 1800):
            raise ValueError("pause seconds must be between 0.5 and 1800")
        if not isinstance(cycles, int) or not (1 <= cycles <= 30):
            raise ValueError("pause cycles must be an integer between 1 and 30")
        if not (0.0 <= awake_between <= 60.0):
            raise ValueError("awake_between must be between 0 and 60 seconds")

        wall_before = int(self.call("/bin/date", "+%s", capture_output=True, timeout=8).stdout.strip())
        self.close_shared_ssh()
        started = time.monotonic()
        for index in range(cycles):
            os.kill(self.vm_process.pid, signal.SIGSTOP)
            try:
                time.sleep(seconds)
            finally:
                with suppress(ProcessLookupError):
                    os.kill(self.vm_process.pid, signal.SIGCONT)
            if index + 1 < cycles and awake_between > 0:
                time.sleep(awake_between)
        elapsed = round(time.monotonic() - started, 3)
        self.connect(same_boot=True)
        wall_after = int(self.call("/bin/date", "+%s", capture_output=True, timeout=8).stdout.strip())
        return {
            "cycles": cycles,
            "pause_seconds": seconds,
            "awake_between": awake_between,
            "host_elapsed_seconds": elapsed,
            "guest_wall_delta_seconds": wall_after - wall_before,
            "same_boot": True,
        }

    def power_cut_and_reboot(self):
        """Hard-kill the VM process (simulated power loss) and boot it again on the same network."""
        if self.vm_process is None or self.vm_launch_spec is None:
            raise RuntimeError("Cannot power-cut a guest without an attached VM launch spec")
        before_boot = self.boot_session
        self.close_shared_ssh()
        if self.vm_process.poll() is None:
            with suppress(ProcessLookupError):
                os.kill(self.vm_process.pid, signal.SIGKILL)
            self.vm_process.wait(timeout=15)
        network = self.vm_launch_spec["network"]
        network.reopen_frames()
        log = Path(self.vm_launch_spec["log"])
        if log.is_file():
            backup = log.with_name(f"{log.stem}-before-power-cut{log.suffix}")
            backup.write_text(log.read_text(errors="replace"))
        cmd = [
            *(arg for arg in self.vm_launch_spec["cmd"] if not str(arg).startswith("--net-fd=")),
            *network.tart_arguments(),
        ]
        with log.open("w") as stream:
            self.vm_process = subprocess.Popen(
                cmd,
                stdout=stream,
                stderr=subprocess.STDOUT,
                pass_fds=(network.fd,),
                env=self.vm_launch_spec["env"],
            )
        self.connect(same_boot=False)
        if before_boot and self.boot_session == before_boot:
            raise RuntimeError("Guest kept the same boot session UUID after a hard power cut")
        self.login()
        return {
            "boot_before": before_boot,
            "boot_after": self.boot_session,
            "boot_changed": True,
        }

    @staticmethod
    def unlock_screen(screen):
        rows = screen.text(str(OCR))
        account = next((row for row in rows if row["text"].strip() == "vmtest"), None)
        if account is None:
            return False
        field = next((row for row in rows
                      if row["text"].strip().casefold().rstrip(":：") in {"enter password", "输入密码"}), None)
        if field is None:
            # macOS omits the placeholder when the password field already
            # has text. Recognize the test login screen by its account and
            # input-source menu before targeting the field below the name.
            input_source = any(row["text"] == "ABC" and row["x"] > 0.75 and row["y"] < 0.08 for row in rows)
            if not (input_source and 0.4 < account["x"] < 0.6 and 0.75 < account["y"] < 0.92):
                return False
            field = {"x": account["x"], "y": account["y"] + 0.047}
        screen.click(round(field["x"] * screen.width), round(field["y"] * screen.height))
        screen.macro("<cmd-down>a<cmd-up>" + password() + "<enter><wait3s>")
        return True

    def approve_app_authorization(self, *action):
        with subprocess.Popen(self.ssh_args(self.cli, "--json", *action), text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as installer:
            submitted = False

            def advance():
                nonlocal submitted
                if installer.poll() is not None:
                    return True
                if submitted:
                    return False
                submitted = self.approve_helper_prompt()
                return False

            try:
                await_condition(75, "The guest did not finish the authorized App action", advance)
                stdout, stderr = installer.communicate()
                if installer.returncode != 0:
                    detail = stderr.strip()
                    with suppress(json.JSONDecodeError, AttributeError):
                        detail = json.loads(stdout).get("error", {}).get("message") or detail
                    raise RuntimeError(f"Guest App action {' '.join(action)} exited {installer.returncode}. {detail}")
            finally:
                if installer.poll() is None:
                    installer.terminate()

    def approve_helper_prompt(self):
        return self.approve_password_prompt(lambda text: "alwaysconnect" in text and (
            "enter your password to allow this" in text or admin_access_prompt(text)
            or "后台服务" in text or "恢复到直连" in text))

    @staticmethod
    def _dismiss_local_network_prompt(screen, rows):
        text = " ".join(row["text"] for row in rows).casefold()
        if "alwaysconnect" not in text or not ("devices on local networks" in text or "本地网络" in text):
            return False
        denies = [row for row in rows if row["text"].strip().replace("’", "'") in {"Don't Allow", "不允许"}]
        allow = next(
            (row for deny in denies for row in rows
             if row["text"].strip() in {"Allow", "允许"}
             and abs(row["y"] - deny["y"]) < 0.04 and abs(row["x"] - deny["x"]) < 0.35),
            None,
        )
        if allow is None:
            return False
        screen.click(round(allow["x"] * screen.width), round(allow["y"] * screen.height))
        return True

    @staticmethod
    def _is_fixture_keychain_prompt(text):
        return all(label in text for label in (
            "alwaysconnect wants to access", "com.alwaysconnect.app", "in your keychain", "login"))

    @staticmethod
    def _submit_password_prompt(screen, rows, matches, *, submit=True, input_password=None,
                                confirm_labels=("ok", "好", "update settings", "allow access"), require_button=False):
        text = " ".join(row["text"] for row in rows).casefold()
        field = next((row for row in rows
                      if row["text"].strip().rstrip(":：").casefold() in {"password", "密码"}
                      and 0.30 < row["x"] < 0.75 and 0.22 < row["y"] < 0.78), None)
        if not matches(text) or not field:
            return False
        if not submit:
            return True
        confirm = next((row for row in rows
                        if row["text"].strip().casefold() in confirm_labels
                        and 0.35 < row["x"] < 0.75 and 0 < row["y"] - field["y"] < 0.18), None)
        if require_button and confirm is None:
            return False
        screen.click(round(field["x"] * screen.width), round(field["y"] * screen.height))
        time.sleep(0.15)
        screen.macro(password() if input_password is None else input_password)
        if confirm is not None:
            screen.click(round(confirm["x"] * screen.width), round(confirm["y"] * screen.height))
        else:
            screen.macro("<enter>")
        time.sleep(0.4)
        return True

    @staticmethod
    def _dismiss_blocking_prompt(screen, rows):
        """Dismiss any unexpected macOS system prompt covering UI or admin dialogs
        (Local Network permission prompt or login-keychain access prompt).

        Wait 0.5 s afterwards before clicking the menu bar icon again: dismissing
        a system prompt collapses the panel and the App ignores menu-bar clicks
        within 0.3 s of closing.
        """
        if Guest._dismiss_local_network_prompt(screen, rows):
            time.sleep(0.5)
            return True
        if Guest._submit_password_prompt(
            screen, rows, Guest._is_fixture_keychain_prompt,
            confirm_labels=("always allow", "始终允许"), require_button=True,
        ):
            time.sleep(0.1)
            return True
        return False

    def approve_password_prompt(self, matches, *, submit=True, input_password=None,
                                confirm_labels=("ok", "好", "update settings", "allow access"),
                                require_button=False, incidental=None):
        connection, secret = self.console()
        with connection:
            screen = Console(connection, secret)
            rows = screen.text(str(OCR))
            if Guest._dismiss_local_network_prompt(screen, rows):
                print("Dismissed incidental local-network prompt", flush=True)
                if incidental is not None:
                    incidental["local_network"] = incidental.get("local_network", 0) + 1
                time.sleep(0.5)
                return False
            if Guest._submit_password_prompt(
                screen, rows, matches, submit=submit, input_password=input_password,
                confirm_labels=confirm_labels, require_button=require_button,
            ):
                return True
            if Guest._submit_password_prompt(
                screen, rows, Guest._is_fixture_keychain_prompt,
                confirm_labels=("always allow", "始终允许"), require_button=True,
            ):
                print("Approved incidental fixture vault prompt", flush=True)
                if incidental is not None:
                    incidental["vault"] = incidental.get("vault", 0) + 1
                time.sleep(0.1)
                return False
            return False

    @staticmethod
    def _is_cstp_key_prompt(text):
        # macOS says "access" when only the version of the App is new to it.
        return bool(
            re.search(r"alwaysconnect wants to (?:sign using|access) key", text)
            and (CSTP_CLIENT_LABEL.casefold() in text or re.search(r'["“]client["”]', text))
            and re.search(r"\bcstp-[a-z0-9]{10}\b", text)
        )

    def approve_cstp_key(self, *, incidental=None):
        return self.approve_password_prompt(
            Guest._is_cstp_key_prompt,
            input_password=CSTP_KEYCHAIN_PASSWORD, confirm_labels=("always allow", "始终允许"),
            require_button=True, incidental=incidental)

    def approve_fixture_vault(self, *, incidental=None):
        return self.approve_password_prompt(
            Guest._is_fixture_keychain_prompt,
            confirm_labels=("always allow", "始终允许"), require_button=True, incidental=incidental)

    def approve_local_network_prompt(self):
        connection, secret = self.console()
        with connection:
            screen = Console(connection, secret)
            rows = screen.text(str(OCR))
            if Guest._dismiss_local_network_prompt(screen, rows):
                # Dismissing a system prompt collapses the panel and the App ignores
                # menu-bar icon clicks within 0.3 s of closing; wait 0.5 s before clicking.
                time.sleep(0.5)
                return True
            return False

    def dismiss_blocking_prompts(self):
        connection, secret = self.console()
        with connection:
            screen = Console(connection, secret)
            rows = screen.text(str(OCR))
            return Guest._dismiss_blocking_prompt(screen, rows)


APP_BUILD_PATHS = ("Sources", "core", "scripts", "project.yml", "install.sh", "third_party", "LICENSE",
                   "THIRD_PARTY_NOTICES.md", "RESPONSIBLE-USE.md")


def reusable_app_archive(sha):
    pointer = WORK / "current-candidate"
    if not pointer.is_file():
        return None
    candidate = pointer.read_text().strip()
    if not re.fullmatch(r"[0-9a-f]{40}-[0-9a-f]{10}", candidate):
        return None
    previous = WORK / "input" / candidate
    old_sha = candidate.split("-", 1)[0]
    clean = subprocess.run(("git", "diff", "--quiet", old_sha, sha, "--", *APP_BUILD_PATHS,
                            ":(exclude)scripts/vm-tests"), cwd=REPO, capture_output=True)
    archive = previous / "AlwaysConnect.zip"
    digest = previous / "AlwaysConnect.sha256"
    if clean.returncode or not archive.is_file() or not digest.is_file():
        return None
    with archive.open("rb") as stream:
        expected = f"{hashlib.file_digest(stream, 'sha256').hexdigest()}  AlwaysConnect.zip"
    return archive if digest.read_text().strip() == expected else None


def verify_staged_app(app):
    command("/usr/bin/codesign", "--verify", "--strict", "--deep", app)
    for component in (
        "Contents/MacOS/AlwaysConnect",
        "Contents/Library/LaunchDaemons/AlwaysConnectHelper",
        "Contents/Resources/openconnect/bin/openconnect",
        "Contents/Resources/openconnect/bin/alwaysconnect-gate",
        "Contents/Resources/proxy-engine/bin/alwaysconnect-proxy",
    ):
        path = app / component
        if not path.is_file() or not os.access(path, os.X_OK):
            raise RuntimeError(f"The candidate is missing {component}")
        if any(item.stat().st_mode & 0o055 != 0o055 for item in (path, path.parent)):
            raise RuntimeError(f"The signed-in guest user could not read {component}")
    for forbidden in (
        "Contents/Resources/hysteria",
        "Contents/Resources/proxy-engine/bin/sing-box-test-server",
    ):
        if (app / forbidden).exists():
            raise RuntimeError(f"The candidate must not ship {forbidden}")
    if any(p.name == "sing-box-test-server" for p in app.rglob("sing-box-test-server")):
        raise RuntimeError("The candidate must not ship the test-only sing-box server")
    with tempfile.TemporaryDirectory(prefix="alwaysconnect-cert-") as directory:
        prefix = Path(directory) / "signer"
        command("/usr/bin/codesign", "-d", f"--extract-certificates={prefix}", app, capture_output=True)
        pin = hashlib.sha1(Path(f"{prefix}0").read_bytes()).hexdigest()
    metadata = plistlib.loads((app / "Contents/Info.plist").read_bytes())
    return pin, metadata["CFBundleShortVersionString"]


def stage_guest_python(inputs):
    """Copy an already installed standalone runtime for guests without CLT."""
    uv = shutil.which("uv")
    if not uv:
        return
    found = subprocess.run((uv, "python", "find", "--offline", "--managed-python", "3.12"),
                           cwd=REPO, text=True, capture_output=True, timeout=12)
    if found.returncode != 0:
        return
    source = Path(found.stdout.strip()).resolve().parent.parent
    target = inputs.resolve() / "guest-python"
    # Preserve the runtime's relative symlinks. Omit user-installed packages
    # and build files: the fixture imports only standard-library modules.
    target.mkdir()
    shutil.copytree(source / "bin", target / "bin", symlinks=True)
    shutil.copytree(source / "lib", target / "lib", symlinks=True,
                    ignore=shutil.ignore_patterns("site-packages", "__pycache__"))
    for path in target.rglob("*"):
        if path.is_symlink() and (Path(os.readlink(path)).is_absolute() or not path.resolve().is_relative_to(target)):
            raise RuntimeError("The standalone guest Python has a non-relocatable symlink")
    command(target / "bin/python3.12", "-I", "-B", "-c",
            "import pathlib, ssl, sys; assert pathlib.Path(sys.prefix) == pathlib.Path(sys.argv[1])",
            target, capture_output=True, timeout=10)


def pinned_sing_box_version():
    text = (REPO / "third_party/sing-box/VERSION").read_text(encoding="utf-8")
    match = re.search(r'^UPSTREAM_VERSION=([0-9][0-9A-Za-z._-]*)$', text, re.MULTILINE)
    if not match:
        raise RuntimeError("Could not read UPSTREAM_VERSION from third_party/sing-box/VERSION")
    return match.group(1)


def stage_proxy_test_server(inputs, *, output=None, cache_dir=None):
    """Build or reuse the pinned test-only sing-box server and stage it into guest inputs.

    Never places the test server inside AlwaysConnect.app and leaves no host-path
    dependency for the guest (guest resolves inputs/sing-box-test-server directly).
    """
    version = pinned_sing_box_version()
    machine = platform.machine()
    cache = Path(cache_dir) if cache_dir is not None else (REPO / ".local-build/sing-box-cache")
    cache.mkdir(parents=True, exist_ok=True)
    cached = cache / f"sing-box-test-server-{version}-darwin-{machine}"
    if not cached.is_file() or not os.access(cached, os.X_OK):
        env = os.environ.copy()
        env["PROXY_ENGINE_CACHE_DIR"] = str(cache)
        with tempfile.TemporaryDirectory(prefix="alwaysconnect-test-server-") as scratch:
            built_tmp = Path(scratch) / "sing-box-test-server"
            env["PROXY_ENGINE_BUILD_TEST_SERVER"] = str(built_tmp)
            command("/bin/bash", REPO / "scripts/bundle-proxy-engine.sh",
                    Path(scratch) / "engine-out", "-", cwd=REPO, env=env, stdout=output)
            if not built_tmp.is_file() or not os.access(built_tmp, os.X_OK):
                raise RuntimeError("Failed to build the pinned test-only sing-box server")
            atomic_tmp = cache / f".{cached.name}.{os.getpid()}.tmp"
            shutil.copy2(built_tmp, atomic_tmp)
            os.chmod(atomic_tmp, 0o755)
            os.replace(atomic_tmp, cached)
    if not cached.is_file() or not os.access(cached, os.X_OK):
        raise RuntimeError("Failed to build the pinned test-only sing-box server")
    staged = Path(inputs) / "sing-box-test-server"
    if staged.exists() or staged.is_symlink():
        staged.unlink()
    shutil.copy2(cached, staged)
    os.chmod(staged, 0o755)
    command("/usr/bin/codesign", "--force", "--sign", "-",
            "--identifier", "com.alwaysconnect.test.sing-box-server",
            staged, capture_output=True)
    command("/usr/bin/codesign", "--verify", "--strict", staged, capture_output=True)
    archs = command("/usr/bin/lipo", "-archs", staged, capture_output=True).stdout.split()
    if machine not in archs:
        raise RuntimeError(f"Staged sing-box-test-server arch mismatch: expected {machine}, got {archs}")
    out = command(staged, "version", capture_output=True, timeout=10).stdout
    if version not in out:
        raise RuntimeError(f"Staged sing-box-test-server version mismatch: expected {version}, got {out!r}")
    return staged


def stage_inputs(reuse_app=False, *, output=None, app_zip=None):
    sha = source_sha()
    paths = (*APP_BUILD_PATHS, "spec/vm-tests", "docs/cli-actions.txt")
    status = command("git", "status", "--porcelain", "--untracked-files=all", "--", *paths,
                     cwd=REPO, capture_output=True).stdout
    if status:
        raise RuntimeError("Commit the App sources and test scripts before staging a signed candidate")
    command("/usr/bin/xcrun", "swiftc", "-O", REPO / "scripts/vm-tests/console-ocr.swift", "-o", OCR)
    if app_zip is not None:
        cached = Path(app_zip).expanduser().resolve()
        if not cached.is_file():
            raise RuntimeError(f"Prebuilt App archive does not exist: {cached}")
    else:
        cached = reusable_app_archive(sha) if reuse_app else None
    if cached is None:
        # The installer keeps the App's file modes. Build with the modes a
        # release has, not this process's private umask.
        command(REPO / "scripts/build-local.sh", cwd=REPO, stdout=output, umask=0o022)
    if source_sha() != sha:
        raise RuntimeError("HEAD changed while building the candidate")
    candidate = f"{sha}-{uuid.uuid4().hex[:10]}"
    inputs = WORK / "input" / candidate
    scripts = inputs / "scripts"
    (scripts / "vm-tests").mkdir(parents=True, exist_ok=True)
    shutil.copy2(REPO / "scripts/alwaysconnect", scripts / "alwaysconnect")
    shutil.copy2(REPO / "install.sh", inputs / "install.sh")
    for script in sorted((REPO / "scripts/vm-tests").glob("*.rb")):
        shutil.copy2(script, scripts / "vm-tests" / script.name)
    for fixture in ("mock_cstp_gateway.py", "cstp_https.py"):
        shutil.copy2(REPO / "scripts/vm-tests" / fixture, scripts / "vm-tests" / fixture)
    stage_guest_python(inputs)
    stage_proxy_test_server(inputs, output=output)
    (inputs / "docs").mkdir()
    shutil.copy2(REPO / "docs/cli-actions.txt", inputs / "docs/cli-actions.txt")
    archive = inputs / "AlwaysConnect.zip"
    if cached is None:
        app = REPO / ".local-build/AlwaysConnect.app"
        pin, version = verify_staged_app(app)
        command("/usr/bin/ditto", "-c", "-k", "--keepParent", app, archive)
    else:
        # Staged ZIPs are immutable. Reuse the bytes as well as the build.
        try:
            os.link(cached, archive)
        except OSError:
            shutil.copy2(cached, archive)
        with tempfile.TemporaryDirectory(prefix="alwaysconnect-archive-") as directory:
            command("/usr/bin/ditto", "-x", "-k", archive, directory)
            pin, version = verify_staged_app(Path(directory) / "AlwaysConnect.app")
        print("Reused the verified signed App from unchanged build inputs", flush=True)
    with archive.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    (inputs / "AlwaysConnect.sha256").write_text(f"{digest}  AlwaysConnect.zip\n")
    command("/usr/bin/xcrun", "swiftc", "-O", REPO / "scripts/vm-tests/guest-display.swift", "-o", inputs / "guest-display")
    command("/usr/bin/xcrun", "swiftc", "-O", REPO / "scripts/vm-tests/quic-reminder-probe.swift", "-o", inputs / "quic-reminder-probe")
    command("/usr/bin/xcrun", "swiftc", "-O", "-parse-as-library", REPO / "scripts/vm-tests/front-trace.swift", "-o", inputs / "front-trace")
    system_check = inputs / "system-check"
    command("/usr/bin/xcrun", "swiftc", "-O", REPO / "Sources/Shared/RootBootstrap.swift",
            REPO / "scripts/vm-tests/system-check.swift", "-o", system_check)
    command("/usr/bin/codesign", "--force", "--sign", "-", "--identifier", "com.alwaysconnect.app",
            system_check, capture_output=True)
    source = command(system_check, "uninstall-script", pin, capture_output=True).stdout
    (inputs / "uninstall-script").write_text(source)
    dry_run = command(system_check, "uninstall-script", pin, "--dry-run", capture_output=True).stdout
    (inputs / "uninstall-dry-run").write_text(dry_run)
    now = datetime.now(timezone.utc)
    back_start = (now - timedelta(hours=24)).strftime("%y%m%d%H%M%SZ")
    fwd_end = (now + timedelta(hours=48)).strftime("%y%m%d%H%M%SZ")
    with tempfile.TemporaryDirectory(prefix="alwaysconnect-fixture-tls-") as tls_dir:
        tls_path = Path(tls_dir)
        (tls_path / "index.txt").write_text("", encoding="utf-8")
        (tls_path / "serial").write_text(f"0{uuid.uuid4().hex[:15]}\n", encoding="utf-8")
        tls_config = tls_path / "fixture-tls.cnf"
        tls_config.write_text(
            "[req]\ndistinguished_name = dn\nprompt = no\n"
            f"[dn]\nCN = {FIXTURE_CERTIFICATE_NAME}\n"
            "[ca]\ndefault_ca = CA_default\n[CA_default]\ndir = .\ndatabase = $dir/index.txt\n"
            "new_certs_dir = $dir\ncertificate = $dir/cert.pem\nserial = $dir/serial\n"
            "private_key = $dir/key.pem\ndefault_md = sha256\npolicy = policy_any\ncopy_extensions = none\n"
            "[policy_any]\ncommonName = supplied\n"
            "[tls]\nbasicConstraints = critical,CA:TRUE\n"
            "keyUsage = critical,digitalSignature,keyEncipherment,keyCertSign\n"
            "extendedKeyUsage = serverAuth\n"
            "subjectAltName = DNS:vm-proxy.example,DNS:vm-hysteria.example,DNS:example.com,"
            "DNS:vm-dns-primary.example,DNS:vm-dns-backup.example,DNS:vm-egress-other.example,IP:127.0.0.1\n",
            encoding="utf-8",
        )
        command("/usr/bin/openssl", "req", "-new", "-nodes", "-newkey", "rsa:2048",
                "-config", tls_config, "-keyout", tls_path / "key.pem",
                "-out", tls_path / "cert.csr", cwd=tls_path, capture_output=True)
        command("/usr/bin/openssl", "ca", "-batch", "-selfsign", "-config", tls_config,
                "-extensions", "tls", "-startdate", back_start, "-enddate", fwd_end,
                "-in", tls_path / "cert.csr", "-out", tls_path / "cert.pem",
                cwd=tls_path, capture_output=True)
        shutil.copy2(tls_path / "key.pem", inputs / "fixture-key.pem")
        shutil.copy2(tls_path / "cert.pem", inputs / "fixture-cert.pem")
    (inputs / "app-version").write_text(version + "\n")
    (inputs / "app-signer").write_text(pin + "\n")
    (inputs / "source-sha").write_text(sha + "\n")
    final_status = command("git", "status", "--porcelain", "--untracked-files=all", "--", *paths,
                           cwd=REPO, capture_output=True).stdout
    if final_status or source_sha() != sha:
        raise RuntimeError("The checked-in App or test files changed during staging")
    (WORK / "current-candidate").write_text(candidate + "\n")


def install(guest, *, app_already_open=False):
    guest.keep_awake()
    if not app_already_open:
        try:
            guest.call(*guest.runner, "install", guest.inputs, timeout=50)
        except subprocess.CalledProcessError as error:
            # Exit 255 is SSH losing its connection, not the installer
            # failing. Installing again is idempotent: it replaces the App.
            if error.returncode != 255:
                raise
            print("Retrying the guest App install after the SSH connection dropped", flush=True)
            guest.call(*guest.runner, "install", guest.inputs, timeout=50)

    def state():
        try:
            reply = guest.call(guest.cli, "status", "--json", timeout=10, capture_output=True)
        except subprocess.CalledProcessError as error:
            # Right after the install SSH can drop once (exit 255); the
            # status read is side-effect free, so read it again.
            if error.returncode != 255:
                raise
            time.sleep(2)
            reply = guest.call(guest.cli, "status", "--json", timeout=10, capture_output=True)
        return json.loads(reply.stdout)

    initial = state()
    if initial["helper"]["installed"] and not initial["helper"]["matches_bundle"]:
        # Launch may already be asking to update an installed service.
        # Let that finish before attempting an explicit install.
        def automatic_update():
            observed = state()
            return observed if observed["waiting"] == "admin" or observed["helper"]["matches_bundle"] else None

        try:
            initial = await_condition(6, "No automatic update prompt", automatic_update)
        except RuntimeError:
            initial = state()
    if initial["waiting"] == "admin":
        await_condition(35, "Could not approve the guest's automatic update", guest.approve_helper_prompt)
    elif not initial["helper"]["matches_bundle"]:
        guest.approve_app_authorization("helper", "install")

    last_stage = "waiting for the installer"
    next_approval = time.monotonic() + 5
    idle_since = None

    def verified():
        nonlocal last_stage, next_approval, idle_since
        try:
            status = state()
            if (status["waiting"] is not None or status["helper"].get("updating", False)
                    or not status["helper"]["matches_bundle"]):
                idle_since = None
                last_stage = f"waiting={status['waiting']!r}, updating={status['helper'].get('updating', False)}"
                if status["waiting"] == "admin" and time.monotonic() > next_approval:
                    guest.approve_helper_prompt()
                    next_approval = time.monotonic() + 5
                return False
            job = guest.root("/bin/launchctl", "print", "system/com.alwaysconnect.app.helper").stdout
            if not re.search(r"^\s+state = running$", job, re.M):
                last_stage = "launchd has not started the replacement service"
                now = time.monotonic()
                if idle_since is None:
                    idle_since = now
                elif now - idle_since >= 7:
                    raise RuntimeError("The matching service is installed and stayed idle")
                return False
            idle_since = None
            last_stage = "checking the App's signed connection"
            return guest.call(*guest.runner, "verify", timeout=12, capture_output=True).stdout.strip()
        except subprocess.CalledProcessError as error:
            if error.stderr:
                last_stage = error.stderr.strip().splitlines()[0][:180]
            return False
        except subprocess.TimeoutExpired:
            return False

    try:
        version = await_condition(75, "The installed service did not become ready", verified)
    except RuntimeError as error:
        status = state()
        if status["waiting"] is not None or status["helper"].get("updating", False) or not status["helper"]["matches_bundle"]:
            raise RuntimeError(f"{error}. Last observation: {last_stage}") from error
        print(f"Reopening the guest App after the installed service stayed idle ({last_stage})", flush=True)
        guest.call(*guest.runner, "reopen", timeout=55)
        idle_since = None
        version = await_condition(25, "The service stayed unavailable after reopening the guest App", verified)
    print(f"Verified guest App and service {version}")
    return version


def launch_detached(guest, action, report, *args, graphical=False):
    # SSH may break in a network-changing case. Keep the runner in the guest
    # and collect its report from a separate, shared directory.
    directory = f"{OUTPUT}/{report.rsplit('/', 1)[0]}" if "/" in report else OUTPUT
    remote_log = f"{directory}/guest.log"
    argv = shlex.join((*guest.runner, action, f"{OUTPUT}/{report}", *args))
    marker = shlex.quote(f"{directory}/exit-code")
    temporary_marker = shlex.quote(f"{directory}/exit-code.partial")
    heartbeat = shlex.quote(f"{directory}/heartbeat")
    runner = f"""
while :; do /bin/date -u +%s > {heartbeat}; /bin/sleep 2; done &
heartbeat_pid=$!
{argv}
exit_code=$?
kill "$heartbeat_pid" 2>/dev/null || true
wait "$heartbeat_pid" 2>/dev/null || true
printf '%s\\n' "$exit_code" > {temporary_marker} && /bin/mv {temporary_marker} {marker}
"""
    launch = f"/usr/bin/nohup /bin/sh -c {shlex.quote(runner)} > {shlex.quote(remote_log)} 2>&1 </dev/null &"
    if graphical:
        guest.graphical_call("/bin/sh", "-c", launch)
    else:
        guest.call("/bin/sh", "-c", launch, timeout=10)


@contextmanager
def guest_socket_job(guest, label, argv, sockets):
    fixture = f"{guest.inputs}/scripts/vm-tests/fixtures.rb"
    # A clone that installs nothing (UPD-03) never reads the shared input
    # volume or runs Ruby before this job. Read and compile the fixture over
    # SSH first, as installing or verifying the App does (DESIGN §111).
    guest.call("/usr/bin/ruby", "-c", fixture, capture_output=True, timeout=30)
    private_dir = guest.root("/usr/bin/mktemp", "-d", "/var/root/alwaysconnect-vm.XXXXXXXX").stdout.strip()
    if not re.fullmatch(r"/var/root/alwaysconnect-vm\.[A-Za-z0-9]{8}", private_dir):
        raise RuntimeError("Expected a private directory for the guest launchd job")
    plist = f"{private_dir}/socket.plist"
    job = {
        "Label": label, "UserName": "vmtest", "GroupName": "staff",
        "ProgramArguments": ["/usr/bin/ruby", fixture, *argv],
        "Sockets": sockets,
    }
    content = base64.b64encode(plistlib.dumps(job)).decode("ascii")
    guest.root("/bin/sh", "-c", 'umask 077; printf %s "$1" | /usr/bin/base64 -D > "$2"', "sh", content, plist)
    try:
        guest.root("/bin/launchctl", "bootstrap", "system", plist)
        try:
            yield
        finally:
            guest.root("/bin/launchctl", "bootout", f"system/{label}")
    finally:
        guest.root("/bin/rm", "-f", plist)
        guest.root("/bin/rmdir", private_dir)


def guest_socket(address, port, kind):
    return {"SockType": kind, "SockFamily": "IPv4", "SockNodeName": address, "SockServiceName": str(port)}


def launch_dns_peer(guest, label, address, baseline, control_dir=None):
    args = ("system-dns", json.dumps(baseline))
    sockets = {"TestDNS": guest_socket(address, 53, "dgram")}
    if control_dir:
        args += (control_dir,)
        sockets["TestDNSTCP"] = guest_socket(address, 53, "stream")
    return guest_socket_job(guest, label, args, sockets)


def socket_job_state(guest, label):
    """Summarize launchd's run record of a guest socket job for a failure message."""
    try:
        printed = guest.root("/bin/launchctl", "print", f"system/{label}").stdout
    except subprocess.SubprocessError:
        return "launchd state unavailable"
    fields = {}
    for key, value in re.findall(r"^\s*(state|runs|last exit code|last terminating signal) = (.+)$", printed, re.M):
        fields.setdefault(key, value.strip())
    return ", ".join(f"{key} = {value}" for key, value in fields.items()) or "launchd printed no run record"


def await_dns_peer(guest, address, label, seconds=DNS_PEER_START_SECONDS):
    """Wait for the first answer; launchd starts the peer on the first query."""
    deadline = time.monotonic() + seconds
    while True:
        try:
            answer = guest.call("/usr/bin/dig", "+time=2", "+tries=1", "+short", f"@{address}",
                                "example.com", "A", capture_output=True, timeout=8).stdout.strip()
        except subprocess.CalledProcessError as error:
            # dig exits 9 when no reply came back; anything else is a real failure.
            if error.returncode != 9:
                raise
            answer = ""
        except subprocess.TimeoutExpired:
            answer = ""
        if answer == "203.0.113.32":
            return
        if answer:
            raise RuntimeError("The guest DNS fixture did not return its test address")
        if time.monotonic() >= deadline:
            raise RuntimeError(f"The guest DNS fixture did not answer within {seconds} s "
                               f"({socket_job_state(guest, label)})")
        time.sleep(0.5)


@contextmanager
def direct_origin(guest, case_id):
    guest.root("/sbin/ifconfig", "lo0", "alias", DIRECT_ORIGIN_IP, "netmask", "255.255.255.255")
    try:
        args = ("direct-origin",)
        sockets = {"VMDirectOrigin": guest_socket(DIRECT_ORIGIN_IP, 443, "stream")}
        if case_id in ("EGR-04", "EGR-06", "EGR-08"):
            args += (f"{OUTPUT}/{case_id}",)
        if case_id == "EGR-08":
            sockets["VMDirectUDP"] = guest_socket(DIRECT_ORIGIN_IP, 443, "dgram")
        if case_id in DIRECT_COUNTER_CASES:
            args += (f"{OUTPUT}/{case_id}/direct-connections",)
        with guest_socket_job(guest, "com.alwaysconnect.vm-tests.direct-origin", args, sockets):
            yield
    finally:
        guest.root("/sbin/ifconfig", "lo0", "-alias", DIRECT_ORIGIN_IP)


@contextmanager
def legacy_proxy_route(guest):
    prefix = "198.19.128.0/17"

    def rows():
        output = guest.call("/usr/sbin/netstat", "-rn", "-f", "inet", capture_output=True, timeout=8).stdout
        return [row.split()[:4] for row in output.splitlines()
                if row.split()[:1] in [["198.19.128/17"], [prefix]]]

    if rows():
        raise RuntimeError("A route already owns the legacy proxy fixture prefix")
    guest.root("/sbin/route", "-n", "add", "-net", prefix, "127.0.0.1")
    legacy = rows()
    if len(legacy) != 1 or legacy[0][1] != "127.0.0.1" or legacy[0][3] != "lo0":
        raise RuntimeError("Guest did not install the legacy loopback route")
    try:
        yield
        if legacy[0] in rows():
            raise RuntimeError("The legacy loopback route survived proxy startup")
    finally:
        # Reclaim only the fixture. The clone itself is retired on teardown.
        if rows() == legacy:
            guest.root("/sbin/route", "-n", "delete", "-net", prefix)


@lru_cache(maxsize=2)
def public_probe_addresses(name):
    try:
        return tuple(dict.fromkeys(entry[4][0] for entry in socket.getaddrinfo(
            name, 443, family=socket.AF_INET, type=socket.SOCK_STREAM)))
    except socket.gaierror as error:
        raise GuestNetworkUnavailable(f"The public preflight hostname {name} did not resolve") from error


def probe_guest_https(guest, name, *, use_system_dns=False):
    arguments = ("/usr/bin/curl", "--disable", "--noproxy", "*", "--silent", "--fail",
                 "--head", "--max-time", "9", "--output", "/dev/null")
    url = f"https://{name}/"
    if use_system_dns:
        try:
            guest.call(*arguments, url, timeout=12)
            return None
        except subprocess.SubprocessError:
            pass
    errors = []
    for address in public_probe_addresses(name):
        try:
            guest.call(*arguments, "--resolve", f"{name}:443:{address}", url, timeout=12)
            return address
        except subprocess.CalledProcessError as error:
            errors.append(f"exit {error.returncode}")
        except subprocess.TimeoutExpired:
            errors.append("timeout")
    raise GuestNetworkUnavailable(f"Guest HTTPS preflight for {name} failed ({', '.join(errors) or 'no IPv4 addresses'})")


@contextmanager
def test_dns(guest, *, product_probe=False, control_dir=None, cstp_gateway=None, loopback=False):
    """Supply a deterministic physical DNS peer inside the disposable guest."""
    import reuse_gate

    hosts = [GUEST_PROBE_HOST]
    if product_probe:
        hosts.append(FALLBACK_PROBE_HOST)
    if guest.dns_fixture:
        baseline, active_control_dir = guest.dns_fixture
        if not all(name in baseline for name in hosts) or (control_dir and control_dir != active_control_dir):
            raise RuntimeError("The active guest DNS fixture does not cover the nested case")
        guest._dns_fixture_depth = getattr(guest, "_dns_fixture_depth", 1) + 1
        try:
            yield baseline
        finally:
            guest._dns_fixture_depth = max(1, getattr(guest, "_dns_fixture_depth", 2) - 1)
        return
    address = "127.0.0.1" if loopback else str(ipaddress.IPv4Address(guest.call(
        "/usr/sbin/ipconfig", "getifaddr", "en0", capture_output=True, timeout=8).stdout.strip()))
    with ThreadPoolExecutor(max_workers=len(hosts)) as probes:
        # Independent HTTPS preflights; each keeps its own time limit.
        baseline = dict(zip(hosts, probes.map(lambda name: probe_guest_https(guest, name), hosts)))
    if cstp_gateway is not None:
        # Two server names for one fixture, so a case can switch servers.
        baseline[CSTP_GATEWAY_NAME] = baseline[CSTP_SECOND_NAME] = str(ipaddress.IPv4Address(cstp_gateway))
    order = guest.root("/usr/sbin/networksetup", "-listnetworkserviceorder").stdout
    service = re.search(r"^\(\d+\) ([^\n]+)\n\(Hardware Port: [^\n]+, Device: en0\)$", order, re.M)
    if service is None:
        raise RuntimeError("Could not identify the guest's primary network service")
    service = service[1]
    original = guest.root("/usr/sbin/networksetup", "-getdnsservers", service).stdout.split()
    original = [item for item in original if re.fullmatch(r"[0-9a-fA-F:.]+", item) and ("." in item or ":" in item)]
    before_dns = None
    with suppress(subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
        before_dns = reuse_gate.unicast_dns_fingerprint(
            guest.call("/usr/sbin/scutil", "--dns", capture_output=True, timeout=6).stdout
        )
    with launch_dns_peer(guest, DNS_JOB, address, baseline, control_dir):
        await_dns_peer(guest, address, DNS_JOB)
        guest.root("/usr/sbin/networksetup", "-setdnsservers", service, address)
        try:
            def resolver_ready():
                try:
                    received = guest.call("/usr/bin/dscacheutil", "-q", "host", "-a", "name", "example.com",
                                          capture_output=True, timeout=6).stdout
                    return "ip_address: 203.0.113.32" in received
                except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    return False

            await_condition(20, "The guest system resolver did not adopt the test DNS peer", resolver_ready)
            guest.dns_fixture = (baseline, control_dir)
            guest._dns_fixture_target = (service, address)
            guest._dns_fixture_depth = 1
            yield baseline
        finally:
            guest.dns_fixture = None
            guest._dns_fixture_target = None
            guest._dns_fixture_depth = 0
            guest.root("/usr/sbin/networksetup", "-setdnsservers", service, *(original or ["Empty"]))

            def dns_restored():
                try:
                    out = guest.call("/usr/sbin/scutil", "--dns", capture_output=True, timeout=6).stdout
                    if before_dns is not None:
                        return reuse_gate.unicast_dns_fingerprint(out) == before_dns
                    if not original and f"nameserver[0] : {address}" in out:
                        return False
                    return "nameserver[0]" in out
                except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    return False

            with suppress(RuntimeError):
                await_condition(12, "Guest DNS did not settle back to pre-fixture unicast state", dns_restored)


def ensure_test_dns_active(guest, *, only_if_nested=True):
    """Re-apply the active test_dns server on en0 after a link-down/DHCP fault.

    When `only_if_nested` is true (default), skip re-applying if the caller is
    about to exit the outermost `test_dns` context immediately — avoiding a
    redundant `setdnsservers <ip>` followed milliseconds later by `Empty` (OFF-01).
    """
    if only_if_nested and getattr(guest, "_dns_fixture_depth", 0) <= 1:
        return
    target = getattr(guest, "_dns_fixture_target", None)
    if not target or not getattr(guest, "dns_fixture", None):
        return
    service, address = target
    guest.root("/usr/sbin/networksetup", "-setdnsservers", service, address)

    def resolver_ready():
        try:
            received = guest.call("/usr/bin/dscacheutil", "-q", "host", "-a", "name", "example.com",
                                  capture_output=True, timeout=6).stdout
            return "ip_address: 203.0.113.32" in received
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            return False

    with suppress(RuntimeError):
        await_condition(12, "Guest resolver did not re-adopt test_dns after link-down", resolver_ready)


def smoke(guest, output):
    with test_dns(guest):
        smoke_with_dns(guest, output)


def fixture_fingerprint(guest, certificate):
    fingerprint = guest.call("/usr/bin/openssl", "x509", "-noout", "-fingerprint", "-sha256",
                             "-in", certificate, capture_output=True, timeout=8).stdout.strip()
    prefix, _, value = fingerprint.partition("=")
    value = value.replace(":", "")
    if "SHA256" not in prefix.upper() or not re.fullmatch(r"[A-Fa-f0-9]{64}", value):
        raise RuntimeError("Could not identify the guest-only test certificate")
    return value.lower()


def fixture_trusted(guest):
    """Return the staged test certificate's SHA-256 if the System keychain holds and trusts it."""
    certificate = f"{guest.inputs}/fixture-cert.pem"
    try:
        value = fixture_fingerprint(guest, certificate)
        listed = guest.call("/usr/bin/security", "find-certificate", "-a", "-Z", "-c", FIXTURE_CERTIFICATE_NAME,
                            SYSTEM_KEYCHAIN, capture_output=True, timeout=8).stdout
        guest.call("/usr/bin/security", "verify-cert", "-q", "-L", "-p", "ssl", "-c", certificate,
                   capture_output=True, timeout=12)
    except (RuntimeError, subprocess.SubprocessError):
        return None
    hashes = {item.lower() for item in re.findall(r"^SHA-256 hash: ([0-9A-Fa-f]{64})$", listed, re.M)}
    return value if value in hashes else None


def trust_fixture_gateway_in_service(guest, certificate):
    """Let the guest's background service trust the fixture gateway without a relay.

    openconnect then checks the gateway against the system roots the service
    keeps for a day, and a fixture CA is never one of those.
    """
    roots = f"{protection_cases.SUPPORT}/system-roots.pem"
    script = ('set -e; umask 077; /bin/mkdir -p "${2%/*}"; '
              '/usr/bin/security find-certificate -a -p '
              '/System/Library/Keychains/SystemRootCertificates.keychain > "$2"; /bin/cat "$1" >> "$2"')
    guest.root("/bin/sh", "-c", script, "sh", certificate, roots, timeout=20)


def trust_fixture_certificate(guest, certificate=None):
    # Clones and the batch's candidate image are disposable. Deleting them
    # discards the test keychain and any authorization state with the guest.
    if certificate is None and guest.fixture_trusted:
        # The prepared image trusts this staged certificate; the clone
        # checked its hash and an SSL trust evaluation before any case.
        return
    certificate = certificate or f"{guest.inputs}/fixture-cert.pem"
    keychain = SYSTEM_KEYCHAIN
    sha256 = fixture_fingerprint(guest, certificate)
    security = ("/bin/launchctl", "asuser", guest.graphical_uid(), "/usr/bin/security")

    def set_trust(*args):
        with subprocess.Popen(guest.root_args(*security, *args), text=True, stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE) as task:
            task.stdin.write(password() + "\n")
            task.stdin.close()
            next_approval = time.monotonic()

            def step():
                nonlocal next_approval
                if task.poll() is not None:
                    if task.returncode != 0:
                        raise RuntimeError(f"Guest certificate trust command failed: {task.stderr.read().strip()}")
                    return True
                if time.monotonic() >= next_approval and guest.approve_password_prompt(lambda text: (
                    "certificate trust settings" in text or "keychain" in text or "证书信任" in text
                )):
                    next_approval = time.monotonic() + 5
                return False

            try:
                await_condition(50, "The guest certificate trust prompt did not finish", step)
            finally:
                if task.poll() is None:
                    task.terminate()

    set_trust("add-trusted-cert", "-d", "-r", "trustRoot", "-p", "ssl", "-k", keychain, certificate)
    return sha256


def delete_fixture_certificate(guest, sha256):
    """Remove a temporary per-case fixture CA from System.keychain on teardown."""
    if not sha256:
        return
    with suppress(RuntimeError, OSError, subprocess.SubprocessError):
        guest.root("/usr/bin/security", "delete-certificate", "-Z", sha256, SYSTEM_KEYCHAIN, timeout=12)


def stage_cstp_identities(directory, address, *, client_valid_seconds=None):
    def openssl(*args):
        command("/usr/bin/openssl", *args, cwd=directory, capture_output=True, timeout=15)

    now = datetime.now(timezone.utc)
    # Backdate fixture certs by 24h so backward clock-jump tests (TIME-01, -3600s)
    # test real timer/TLS behavior instead of tripping synthetic notBefore=now.
    back_start = (now - timedelta(hours=24)).strftime("%y%m%d%H%M%SZ")
    fwd_end = (now + timedelta(hours=48)).strftime("%y%m%d%H%M%SZ")
    (directory / "index.txt").write_text("", encoding="utf-8")
    # Use a unique random positive 64-bit hex serial per fixture so multiple CSTP
    # runs on a shared clone (or multi-seed CHAOS-01) never collide on (Issuer, Serial)
    # in macOS System.keychain.
    (directory / "serial").write_text(f"0{uuid.uuid4().hex[:15]}\n", encoding="utf-8")
    ca_cfg = directory / "cstp-ca.cnf"
    ca_cfg.write_text(
        "[req]\ndistinguished_name=dn\nprompt=no\n"
        "[dn]\nCN=AlwaysConnect CSTP fixture CA\n"
        "[ca]\ndefault_ca=CA_default\n[CA_default]\ndir=.\ndatabase=$dir/index.txt\n"
        "new_certs_dir=$dir\ncertificate=$dir/ca.pem\nserial=$dir/serial\nprivate_key=$dir/ca.key\n"
        "default_md=sha256\npolicy=policy_any\ncopy_extensions=none\n"
        "[policy_any]\ncommonName=supplied\n"
        "[ca_ext]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n"
        "[server_ext]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n"
        "authorityKeyIdentifier=keyid:always\nextendedKeyUsage=serverAuth\n"
        f"subjectAltName=DNS:{CSTP_GATEWAY_NAME},DNS:{CSTP_SECOND_NAME},IP:{address},"
        "DNS:vm-proxy.example,DNS:vm-dns-primary.example,DNS:vm-dns-backup.example,DNS:www.gstatic.com\n"
        "[client_ext]\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\n"
        "extendedKeyUsage=clientAuth\nauthorityKeyIdentifier=keyid:always\n",
        encoding="utf-8",
    )
    openssl("req", "-new", "-nodes", "-newkey", "rsa:2048",
            "-config", str(ca_cfg), "-keyout", "ca.key", "-out", "ca.csr")
    openssl("ca", "-batch", "-selfsign", "-config", str(ca_cfg), "-extensions", "ca_ext",
            "-startdate", back_start, "-enddate", fwd_end, "-in", "ca.csr", "-out", "ca.pem")
    openssl("req", "-new", "-nodes", "-newkey", "rsa:2048", "-subj", "/CN=CSTP fixture server",
            "-keyout", "server.key", "-out", "server.csr")
    openssl("ca", "-batch", "-config", str(ca_cfg), "-extensions", "server_ext",
            "-startdate", back_start, "-enddate", fwd_end, "-in", "server.csr", "-out", "server.pem")
    openssl("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", "client.key")
    openssl("req", "-new", "-key", "client.key", "-subj", "/CN=CSTP fixture client", "-out", "client.csr")
    expires_epoch = None
    if client_valid_seconds is not None:
        start = (now - timedelta(seconds=60)).strftime("%y%m%d%H%M%SZ")
        end_dt = now + timedelta(seconds=int(client_valid_seconds))
        end = end_dt.strftime("%y%m%d%H%M%SZ")
        expires_epoch = int(end_dt.timestamp())
        openssl("ca", "-batch", "-config", str(ca_cfg), "-extensions", "client_ext",
                "-startdate", start, "-enddate", end, "-in", "client.csr", "-out", "client.pem")
    else:
        openssl("ca", "-batch", "-config", str(ca_cfg), "-extensions", "client_ext",
                "-startdate", back_start, "-enddate", fwd_end, "-in", "client.csr", "-out", "client.pem")
    openssl("pkcs12", "-export", "-inkey", "client.key", "-in", "client.pem",
            "-name", CSTP_CLIENT_LABEL, "-out", "client.p12", "-passout", f"pass:{CSTP_KEYCHAIN_PASSWORD}")
    for name in ("ca.key", "ca.csr", "client.key", "client.csr", "server.csr", "cstp-ca.cnf",
                 "index.txt", "index.txt.old", "index.txt.attr", "index.txt.attr.old",
                 "serial", "serial.old", "01.pem", "02.pem", "03.pem"):
        (directory / name).unlink(missing_ok=True)
    return expires_epoch


def cstp_host_address(guest, router):
    # gvproxy maps this address in the guest network to host loopback
    # (usernet.py), so the fixture never listens on a host LAN interface.
    value = usernet.HOST_ADDRESS
    route = guest.call("/sbin/route", "-n", "get", "-inet", value, capture_output=True, timeout=8).stdout
    if router != usernet.GATEWAY_ADDRESS or not re.search(r"^\s*interface:\s+en0\s*$", route, re.M):
        raise GuestNetworkUnavailable("The guest does not reach the host through its userspace network")
    return value


@contextmanager
def cstp_host_gateway(local, *, require_client_cert):
    """Run mock_cstp_gateway.py directly on host loopback (reached via gvproxy NAT
    at HOST_ADDRESS). Every guest packet travels only on the configured gateway
    IP:port — which login and tunnel pf rules already allow on any card — with no
    SSH hairpin through guest en0:22 and no foreign com.apple/100.VMTestGateway
    pf anchor ahead of com.apple/300.AlwaysConnect."""
    ready = local / "ready.json"
    ready.unlink(missing_ok=True)
    identity = ("--require-client-cert", str(local / "ca.pem")) if require_client_cert else ()
    args = (
        sys.executable, "-I", "-B", str(Path(__file__).resolve().parent / "mock_cstp_gateway.py"),
        "--listen", "127.0.0.1", "--port", "0",
        "--cert", str(local / "server.pem"), "--key", str(local / "server.key"),
        "--expected-server-name", CSTP_GATEWAY_NAME,
        *identity,
        "--control-dir", str(local),
    )
    with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.PIPE, text=True) as child:
        def is_ready():
            if child.poll() is not None:
                err = (child.stderr.read() or "").strip() if child.stderr else ""
                raise RuntimeError(f"Host CSTP gateway exited {child.returncode}: {err}")
            return ready.is_file()

        try:
            await_condition(8, "The host CSTP gateway did not start", is_ready)
            port = int(json.loads(ready.read_text(encoding="utf-8"))["port"])
            yield port
        finally:
            if child.poll() is None:
                child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)
            ready.unlink(missing_ok=True)


# This root command invokes the system tcpdump, writes as the test user,
# and exports only counts from the two bounded probe windows.
CSTP_PACKET_OBSERVER = r"""
require 'etc'
require 'json'
require 'open3'
require 'ipaddr'
directory, address, guest_stop = ARGV
account = Etc.getpwnam('vmtest')
abort unless Process.euid.zero? && IPAddr.new(address).ipv4?
abort unless directory == '/Volumes/My Shared Files/output/OWN-TUN-02/cstp'
abort if guest_stop && !guest_stop.match?(/\A\/private\/var\/root\/alwaysconnect-cstp-[0-9a-f]{12}\.stop\z/)
at_exit { File.unlink(guest_stop) if guest_stop && File.file?(guest_stop) rescue nil }

def wait_for(directory, path, seconds, guest_stop)
  deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + seconds
  until File.file?(File.join(directory, path))
    abort 'Packet observer stopped' if Process.clock_gettime(Process::CLOCK_MONOTONIC) >= deadline ||
      (guest_stop && File.file?(guest_stop)) || File.file?(File.join(directory, 'observer-stop'))
    sleep 0.05
  end
end

def report(directory, account, name, data)
  writer = fork do
    Process::GID.change_privilege(account.gid)
    Process::UID.change_privilege(account.uid)
    path = File.join(directory, name)
    File.open(path + '.partial', File::WRONLY | File::CREAT | File::EXCL | File::NOFOLLOW, 0600) do |file|
      file.write(JSON.generate(data))
    end
    File.rename(path + '.partial', path)
    exit! 0
  end
  abort 'Packet observer could not write its result' unless Process.wait2(writer).last.success?
end

%w[direct holding].each do |phase|
  wait_for(directory, "#{phase}.request", 180, guest_stop)
  Open3.popen3({'LC_ALL' => 'C'}, '/usr/sbin/tcpdump', '--immediate-mode', '-nn',
               '-s', '96', '-i', 'en0', '-w', File::NULL, "ip and dst host #{address} and tcp dst port 443") do |input, _, errors, capture|
    input.close
    begin
      line = IO.select([errors], nil, nil, 6) && errors.gets
      abort "Packet capture did not listen on en0 (#{line.to_s.scrub.strip})" unless
        line.to_s.start_with?('tcpdump: listening on en0,')
      report(directory, account, "#{phase}.ready", {})
      wait_for(directory, "#{phase}.stop", 20, guest_stop)
    ensure
      Process.kill('INT', capture.pid) if capture.alive?
      unless capture.join(4)
        Process.kill('KILL', capture.pid)
        capture.join
      end
    end
    stats = errors.read
    packets = stats[/^([0-9]+) packets? captured$/, 1]
    drops = stats.scan(/^([0-9]+) packets? dropped by /).flatten
    abort 'Packet capture did not return complete statistics' unless capture.value.success? && packets && !drops.empty?
    report(directory, account, "#{phase}.json", { packets: packets.to_i, drops: drops.sum(&:to_i) })
  end
end
"""


@contextmanager
def cstp_packet_observer(guest, local, remote, address):
    guest_stop = f"/private/var/root/alwaysconnect-cstp-{uuid.uuid4().hex[:12]}.stop"
    proc = subprocess.Popen(
        guest.root_args("/usr/bin/ruby", "-e", CSTP_PACKET_OBSERVER, remote, address, guest_stop, dedicated=True),
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    with suppress(BrokenPipeError, OSError):
        proc.stdin.write(password() + "\n")
        proc.stdin.close()
    try:
        yield
    finally:
        (local / "observer-stop").touch()
        with suppress(OSError, subprocess.SubprocessError):
            guest.root("/usr/bin/touch", guest_stop, timeout=6)
        stderr = ""
        try:
            _, stderr = proc.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            with suppress(ProcessLookupError):
                proc.terminate()
            try:
                _, stderr = proc.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                with suppress(ProcessLookupError):
                    proc.kill()
                with suppress(subprocess.TimeoutExpired):
                    _, stderr = proc.communicate(timeout=3)
        if proc.returncode not in (0, None):
            detail = (stderr or "").splitlines()
            if detail and detail[-1] != "Packet observer stopped":
                print(f"CSTP packet observer exit {proc.returncode}: {detail[-1][:160]}", flush=True)
            if (local / "holding.json").is_file():
                raise subprocess.CalledProcessError(proc.returncode, proc.args, stderr=stderr)


@contextmanager
def cstp_guest_identity(guest, p12):
    security = ("/usr/bin/security",)
    original = shlex.split(guest.graphical_call(*security, "list-keychains", "-d", "user").stdout)
    password_val = CSTP_KEYCHAIN_PASSWORD
    stem = _new_cstp_keychain_stem()
    keychain = f"/Users/vmtest/Library/Keychains/{stem}.keychain-db"
    print(f"Created guest CSTP keychain {stem}", flush=True)
    signed = guest.call("/usr/bin/codesign", "-dv", "--verbose=4", batch.APP_EXECUTABLE,
                        capture_output=True, timeout=8).stderr
    cdhash = re.search(r"^CDHash=([0-9a-f]{40})$", signed, re.M)
    if not cdhash:
        raise RuntimeError("Could not identify the signed guest App's key partition")
    partitions = f"apple-tool:,apple:,cdhash:{cdhash[1]}"
    # Run create, settings, unlock, import, partition-list, and search-list
    # update in one graphical user session so securityd keeps the same audit
    # session and unlock state across every step without auto-locking.
    setup = (
        'set -eu; '
        'pw="$1"; kc="$2"; p12="$3"; app="$4"; parts="$5"; shift 5; '
        'cleanup() { /usr/bin/security delete-keychain "$kc" >/dev/null 2>&1 || true; }; '
        'trap cleanup ERR; '
        '/usr/bin/security create-keychain -p "$pw" "$kc"; '
        '/usr/bin/security set-keychain-settings "$kc"; '
        '/usr/bin/security unlock-keychain -p "$pw" "$kc"; '
        '/usr/bin/security import "$p12" -k "$kc" -f pkcs12 -P "$pw" -T "$app"; '
        'i=0; '
        'while ! /usr/bin/security set-key-partition-list -S "$parts" -t private -s -k "$pw" "$kc" >/dev/null 2>&1; do '
        '  i=$((i + 1)); '
        '  if [ "$i" -ge 4 ]; then '
        '    /usr/bin/security set-key-partition-list -S "$parts" -t private -s -k "$pw" "$kc" >/dev/null; '
        '  fi; '
        '  sleep 0.3; '
        '  /usr/bin/security unlock-keychain -p "$pw" "$kc"; '
        'done; '
        '/usr/bin/security list-keychains -d user -s "$kc" "$@"; '
        'trap - ERR'
    )
    guest.graphical_call("/bin/bash", "-c", setup, "cstp-identity",
                         password_val, keychain, p12, batch.APP_EXECUTABLE, partitions, *original,
                         timeout=20)
    with ExitStack() as cleanup:
        cleanup.callback(guest.graphical_call, *security, "delete-keychain", keychain)
        cleanup.callback(guest.graphical_call, *security, "list-keychains", "-d", "user", "-s", *original)
        yield


@contextmanager
def own_tunnel_fixture(guest, output, case_id, *, client_valid_seconds=None):
    route = guest.call("/sbin/route", "-n", "get", "-inet", "default", capture_output=True, timeout=8).stdout
    interface = re.search(r"^\s*interface:\s+en0\s*$", route, re.M)
    gateway = re.search(r"^\s*gateway:\s+(\S+)\s*$", route, re.M)
    if not interface or not gateway:
        raise RuntimeError("Expected a guest IPv4 route through the userspace network interface")
    router = ipaddress.IPv4Address(gateway[1])
    if not router.is_private or router.is_loopback:
        raise RuntimeError("Expected the private userspace network router")
    address = cstp_host_address(guest, str(router))
    local = output / "cstp"
    local.mkdir(mode=0o700)
    remote = f"{OUTPUT}/{case_id}/cstp"
    keychain = "login.keychain-db"
    security = ("/usr/bin/security",)
    with ExitStack() as cleanup:
        cleanup.callback(shutil.rmtree, local)
        if guest.dns_fixture is not None:
            raise RuntimeError("CSTP needs its own guest DNS fixture")
        dns_dir = guest.call("/usr/bin/mktemp", "-d", "/tmp/alwaysconnect-dns.XXXXXXXX",
                             capture_output=True, timeout=8).stdout.strip()
        if not re.fullmatch(r"/tmp/alwaysconnect-dns\.[A-Za-z0-9]{8}", dns_dir):
            raise RuntimeError("Expected a dedicated guest DNS fixture directory")
        cleanup.callback(guest.call, "/usr/bin/find", dns_dir, "-depth", "-delete", timeout=8)
        baseline = cleanup.enter_context(test_dns(guest, product_probe=True, control_dir=dns_dir, cstp_gateway=address))
        expires_epoch = stage_cstp_identities(local, address, client_valid_seconds=client_valid_seconds)
        ca_sha256 = trust_fixture_certificate(guest, f"{remote}/ca.pem")
        cleanup.callback(delete_fixture_certificate, guest, ca_sha256)
        cleanup.enter_context(cstp_guest_identity(guest, f"{remote}/client.p12"))
        account = "vm-cstp-fixture@account"
        service = "com.alwaysconnect.app"
        cfg_dir = guest.call("/usr/bin/mktemp", "-d", "/tmp/alwaysconnect-cstp-cfg.XXXXXXXX",
                             capture_output=True, timeout=8).stdout.strip()
        if not re.fullmatch(r"/tmp/alwaysconnect-cstp-cfg\.[A-Za-z0-9]{8}", cfg_dir):
            raise RuntimeError("Expected a dedicated guest settings snapshot directory")
        cfg_snapshot = f"{cfg_dir}/settings.json"
        cleanup.callback(guest.call, "/bin/rm", "-rf", cfg_dir, timeout=8)
        guest.call(guest.cli, "config", "export", cfg_snapshot, "--snapshot", timeout=12)
        cleanup.callback(guest.graphical_call, *guest.runner, "cstp-restore-settings", cfg_snapshot, timeout=60)
        guest.call(guest.cli, "config", "set", "general.auto_connect_on_launch", "off", timeout=12)
        vault = {account: CSTP_FIXTURE_PASSWORD}
        if case_id == "SEC-06":
            vault[f"proxy@proxy-{security_cases.PROXY_ROUTE}"] = security_cases.PROXY_PASSWORD
        guest.graphical_call(*security, "add-generic-password", "-a", "vault", "-s", service,
                             "-G", json.dumps(list(vault)), "-w", json.dumps(vault),
                             "-A", keychain)
        cleanup.callback(guest.graphical_call, *security, "delete-generic-password", "-a", "vault",
                         "-s", service, keychain)
        defaults = ("/usr/bin/defaults",)
        suite = "group.com.alwaysconnect.app"
        guest.graphical_call(*defaults, "write", suite, "username", "-string", "vm-cstp-fixture")
        cleanup.callback(guest.graphical_call, *defaults, "delete", suite, "username")
        if case_id in connected_cases.NO_CERTIFICATE_CASES:
            (local / "no-client-certificate").touch()
            trust_fixture_gateway_in_service(guest, f"{remote}/ca.pem")
            cleanup.callback(guest.root, "/bin/rm", "-f", f"{protection_cases.SUPPORT}/system-roots.pem")
            identity = "none"
        else:
            certificate_der = subprocess.run(
                ("/usr/bin/openssl", "x509", "-in", local / "client.pem", "-outform", "DER"),
                capture_output=True, check=True, timeout=10).stdout
            identity = hashlib.sha256(certificate_der).hexdigest()
        guest.graphical_call(*guest.runner, "cstp-select-identity", identity, timeout=60)
        port = cleanup.enter_context(
            cstp_host_gateway(local, require_client_cert=case_id not in connected_cases.NO_CERTIFICATE_CASES)
        )
        options_payload = {"address": address, "hostname": CSTP_GATEWAY_NAME,
                           "second_hostname": CSTP_SECOND_NAME,
                           "port": port, "gateway_port": port,
                           "host_gateway": True,
                           "physical_dns": dns_dir,
                           "public_probe": baseline[GUEST_PROBE_HOST]}
        if expires_epoch is not None:
            options_payload["client_cert_expires_epoch"] = expires_epoch
        batch.write_report(local / "options.json", options_payload)
        if case_id == "OWN-TUN-02":
            cleanup.enter_context(cstp_packet_observer(guest, local, remote, baseline[GUEST_PROBE_HOST]))
        yield


def proxy_doh(guest, output):
    with test_dns(guest):
        try:
            trust_fixture_certificate(guest)
        except (RuntimeError, OSError):
            with suppress(OSError, ValueError):
                connection, secret = guest.console()
                with connection:
                    (output / "certificate-prompt.png").write_bytes(Console(connection, secret).screenshot())
            raise
        launch_detached(guest, "proxy-doh-report", "proxy-doh.json")
        done = output / "exit-code"
        await_condition(120, "The DoH test did not finish", done.is_file)
        if done.read_text().strip() != "0":
            raise RuntimeError(f"The DoH test failed. See {output / 'guest.log'}")
        result = json.loads((output / "proxy-doh.json").read_text())
        result["sha"] = source_sha()
        (output / "proxy-doh.json").write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps(result, indent=2))


def smoke_with_dns(guest, output):
    launch_detached(guest, "smoke", "report.json")
    done = output / "exit-code"
    await_condition(240, "The guest smoke suite did not produce a completion marker", done.is_file)
    report = json.loads((output / "report.json").read_text())
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if done.read_text().strip() != "0" or report.get("sha") != source_sha():
        log = guest.root("/usr/bin/tail", "-n", "120", "/Library/Logs/AlwaysConnect/helper.log").stdout
        (output / "service-tail.log").write_text(log)
        raise RuntimeError("The guest smoke suite failed")


@contextmanager
def hysteria_vault(guest, *, include_rejections=False, allow_uninstalled=False):
    if getattr(guest, "hysteria_vault_active", False):
        yield
        return
    guest.root("/usr/bin/sudo", "-u", "nobody", "/bin/test", "-x",
               "/Library/Application Support/AlwaysConnect-proxy-engine/bin/alwaysconnect-proxy")
    # Match HYSTERIA_TEST_ROUTE and the fixture server's synthetic password.
    vault = {"proxy@proxy-0DD514B3-29AD-4E93-8311-C9AC50CAB3E7": "vm-fixture-auth"}
    if include_rejections:
        # Match the separate wrong-password and wrong-pin routes in HY-03.
        vault["proxy@proxy-358FC6D3-EA44-4465-97AA-B67FD65D7DFB"] = uuid.uuid4().hex
        vault["proxy@proxy-4EE62777-A9F6-4E29-A893-D19EE7EB3333"] = "vm-fixture-auth"
    item = ("-s", "com.alwaysconnect.app", "-a", "vault")
    # Omit -U so a clone with an existing vault fails setup without replacing it.
    guest.graphical_call("/usr/bin/security", "add-generic-password", *item, "-w", json.dumps(vault),
                         "-T", batch.APP_EXECUTABLE)
    guest.hysteria_vault_active = True
    try:
        yield
    finally:
        guest.hysteria_vault_active = False
        # Uninstall removes this synthetic vault along with the App.
        if not allow_uninstalled or not lifecycle_cases._file_absent(guest, lifecycle_cases.APP):
            guest.graphical_call("/usr/bin/security", "delete-generic-password", *item)


def keychain_item_present(guest, *attributes):
    """Look for the App's keychain items without reading a secret, which would ask for permission."""
    try:
        guest.graphical_call("/usr/bin/security", "find-generic-password", "-s", "com.alwaysconnect.app", *attributes)
    except subprocess.CalledProcessError as error:
        if error.returncode != 44:  # item not found
            raise
        return False
    return True


def wait_for_guest_case(guest, case_id, done, *, ready=None, timeout=None):
    next_approval = 0.0
    cstp = case_id in CSTP_KEY_CASES or case_id in ("ROUTE-01", "CLI-11")
    needs_vault = (case_id in HYSTERIA_VAULT_CASES or case_id in protection_cases.OWN_VAULT_CASES
                   or cstp or case_id in ("PRX-07", "OBS-06", "OBS-07", "OBS-09", "OD-02", "DIAG-08"))

    def completed():
        nonlocal next_approval
        if done.is_file() or (ready is not None and ready.is_file()):
            return True
        if cstp and guest.approve_cstp_key():
            print("Approved the disposable guest's CSTP signing key", flush=True)
            return False
        if needs_vault and time.monotonic() >= next_approval:
            if guest.approve_fixture_vault():
                print("Approved the disposable guest's fixture vault", flush=True)
            next_approval = time.monotonic() + 2
        if cstp:
            guest.approve_local_network_prompt()
        return False

    timeout = timeout or (65 if ready is not None else 540)
    await_condition(timeout, f"{case_id} did not publish the expected detached case marker", completed)


def hysteria_recovery(guest, output):
    with test_dns(guest), hysteria_vault(guest):
        result = run_case(guest, output, "HY-02")
    result.update(sha=source_sha(), unprivileged_client_executable=True)
    if result["status"] == "pass":
        result.update(no_peer_blocked=True, connected_via_fixture=True, https_recovered=True)
    batch.write_report(output / "hysteria.json", result)
    print(json.dumps(result, indent=2))
    if result["status"] != "pass":
        raise RuntimeError(f"HY-02 {result['status']}. See {output / 'hysteria.json'}")


def hysteria_outage_reason(log, start, end):
    pattern = re.compile(
        r"(?:hysteria2\[0\]: |managed proxy\[0\]: |split proxy: 经代理打开 vm-hysteria\.example 失败：)"
        r"(UDP 出不去|服务器没回应|连不上服务器（连接超时或不可达）|TLS 握手中断（服务器关闭或重置连接）)"
        r"(?: \([^\r\n]*\))?"
    )
    for line in reversed(log.splitlines()):
        at, _, message = line.partition(" ")
        if start <= at <= end and (match := pattern.fullmatch(message)):
            return {"at": at, "reason": match[1]}
    return None


def record_hysteria_outage_reason(guest, evidence):
    outage = evidence.get("observed", {}).get("outage", {})
    if "ended_at" not in outage:
        return
    # The split status CLI only exposes mode flags. Keep a bounded, matched
    # reason from the guest service log and discard the rest of the log.
    try:
        log = guest.root("/usr/bin/tail", "-n", "200", "/Library/Logs/AlwaysConnect/helper.log").stdout
    except subprocess.SubprocessError:
        outage["reason_log_available"] = False
        if evidence["status"] == "pass":
            evidence.update(status="blocked", notes="Could not read the guest Hysteria2 outage reason log")
        return
    outage["reason_log_available"] = True
    outage["reason"] = hysteria_outage_reason(log, outage["started_at"], outage["ended_at"])
    if evidence["status"] == "pass" and outage["reason"] is None:
        evidence.update(status="fail", notes="No Hysteria2 upstream failure reason was found in the captured outage log")


PROXY_STARTUP_WARNING = "本机 DNS 端口 53 暂不可用"


def proxy_startup_panel_reason(rows):
    # Vision may put the port and reason on one line or two.
    text = re.sub(r"\s+", "", "".join(row["text"] for row in rows))
    return PROXY_STARTUP_WARNING if re.sub(r"\s+", "", PROXY_STARTUP_WARNING) in text else None


def observe_proxy_startup_conflict(guest):
    panel = lifecycle_cases._open_panel(guest)
    try:
        reason = await_condition(12, "The proxy panel did not report the occupied DNS port",
                                 lambda: proxy_startup_panel_reason(panel()))
        reply = guest.call(guest.cli, "--json", "split", "status", capture_output=True, timeout=8)
        state = json.loads(reply.stdout).get("result", {})
        if state.get("proxy") is not True or state.get("proxy_running") is not False:
            raise RuntimeError("The requested only-proxy session was not stopped while the DNS port was occupied")
        return {"proxy_requested": True, "proxy_running": False, "panel_reason": reason, "dns_fixture_answers": 1}
    finally:
        panel(click=True)


def launch_proxy_startup(guest, case_dir, arguments):
    ready = case_dir / "startup-dns-requested"
    done = case_dir / "exit-code"

    def confirms_conflict():
        try:
            reply = guest.call("/usr/bin/dig", "+time=1", "+tries=1", "+short", "@127.0.0.1", "vm-proxy.example", "A",
                               capture_output=True, timeout=4)
        except subprocess.SubprocessError:
            return False
        return reply.stdout.strip() == DIRECT_ORIGIN_IP

    receipt = {}
    with ExitStack() as conflict:
        try:
            conflict.enter_context(launch_dns_peer(guest, "com.alwaysconnect.vm-tests.conflict", "127.0.0.1", {}))
            await_condition(10, "The conflicting guest DNS socket did not answer", confirms_conflict)
        except (RuntimeError, subprocess.SubprocessError):
            return "The synthetic peer did not establish the guest's loopback UDP/53 conflict"

        launch_detached(guest, "case", "PRX-09/result.json", *arguments)
        try:
            await_condition(40, "The guest did not request only-proxy mode", lambda: ready.is_file() or done.is_file())
            if not done.is_file():
                receipt["occupied"] = observe_proxy_startup_conflict(guest)
        except RuntimeError as error:
            receipt["error"] = str(error)
        except (ValueError, subprocess.SubprocessError):
            receipt["error"] = "Could not observe the guest proxy startup status"

    # Bootout has completed. The child only observes status and traffic from here.
    if not done.is_file():
        batch.write_report(case_dir / "startup-dns-released", receipt)
    return None


def proxy_startup(guest, output):
    with test_dns(guest):
        result = run_case(guest, output, "PRX-09")
    result["sha"] = source_sha()
    batch.write_report(output / "proxy-startup.json", result)
    print(json.dumps(result, ensure_ascii=False, indent=2))
    if result["status"] != "pass":
        raise RuntimeError(f"PRX-09 did not pass. See {output / 'proxy-startup.json'}")


def fallback(guest, output):
    with test_dns(guest, product_probe=True):
        fallback_with_dns(guest, output)


def fallback_with_dns(guest, output):
    guest.root("/bin/test", "-x", "/Library/Application Support/AlwaysConnect/network-fallback/reset-network.sh")
    job = guest.root("/bin/launchctl", "print", FALLBACK_JOB).stdout
    if "state = not running" not in job:
        raise RuntimeError("The independent recovery job should be idle before registration")
    guest.call(guest.cli, "run", "--timeout", "8", "--max-offline", "12", "--", "/usr/bin/true", timeout=25)
    guest.root("/bin/test", "!", "-e", FALLBACK_FILE)

    guest.call(*guest.runner, "fallback-abandon", f"{OUTPUT}/fallback-online-started", timeout=12)
    guest.root("/bin/test", "-e", FALLBACK_FILE)

    def fallback_idle():
        if "state = not running" not in guest.root("/bin/launchctl", "print", FALLBACK_JOB).stdout:
            return False
        try:
            guest.root("/bin/test", "!", "-e", FALLBACK_FILE)
        except subprocess.CalledProcessError:
            return False
        return True

    await_condition(40, "An expired online registration did not clear", fallback_idle)
    guest.graphical_call("/usr/bin/security", "add-generic-password", "-U", "-s", "com.alwaysconnect.app",
                         "-a", "vm-fixture@account", "-w", "synthetic-vm-password", "-T",
                         "/Applications/AlwaysConnect.app/Contents/MacOS/AlwaysConnect")
    app_pid = guest.call("/usr/bin/pgrep", "-fx",
                         r"/Applications/AlwaysConnect\.app/Contents/MacOS/AlwaysConnect",
                         capture_output=True, timeout=8).stdout.strip()
    if not app_pid.isdecimal():
        raise RuntimeError("Expected one graphical App process in the guest")

    # This observer uses system binaries in the guest. Keep it alive if the
    # test hold drops its SSH connection. Killing the service cannot clear pf.
    watcher = f"""
trap '' HUP
for tick in $(/usr/bin/jot 55); do
    if /sbin/pfctl -a {PROTECTION_ANCHOR} -s rules 2>/dev/null | /usr/bin/grep -q '^block'; then
        /usr/bin/plutil -extract deadline raw -o - {shlex.quote(FALLBACK_FILE)} || exit 2
        /bin/sleep 6
        /bin/launchctl kill SIGKILL system/com.alwaysconnect.app.helper &&
            /bin/kill -KILL {app_pid}
        exit $?
    fi
    /bin/sleep 1
done
exit 1
"""
    with subprocess.Popen(guest.root_args("/bin/sh", "-c", watcher), text=True, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as observer:
        observer.stdin.write(password() + "\n")
        observer.stdin.close()
        try:
            launch_detached(guest, "fallback", "fallback.json")
            done = output / "exit-code"
            await_condition(125, "The independent recovery test did not finish", done.is_file)
            if done.read_text().strip() != "0" or observer.wait(timeout=12) != 0:
                raise RuntimeError(f"The independent recovery test failed. See {output / 'guest.log'}")
            deadline = int(observer.stdout.read().strip())
        finally:
            if observer.poll() is None:
                observer.terminate()

    rules = guest.root("/sbin/pfctl", "-a", PROTECTION_ANCHOR, "-s", "rules").stdout
    if rules.strip():
        raise RuntimeError("The independent job left protection rules active")
    await_condition(35, "The recovery job has not returned to idle", fallback_idle)
    report = json.loads((output / "fallback.json").read_text())
    if report["recovered_at"] < deadline:
        raise RuntimeError(f"HTTPS recovered {deadline - report['recovered_at']}s before the recorded deadline")
    report.update(sha=source_sha(), app_and_helper_terminated=True, protection_anchor_cleared=True,
                  fallback_job_idle=True, deadline_removed=True, cancellation=True, expiry_while_online=True)
    (output / "fallback.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


def fallback_reboot(guest, output):
    def boot_id():
        return guest.call("/usr/sbin/sysctl", "-n", "kern.bootsessionuuid", capture_output=True, timeout=8).stdout.strip()

    before = boot_id()
    guest.call(*guest.runner, "fallback-abandon", f"{OUTPUT}/fallback-reboot-started", "150", timeout=15)
    leased = json.loads(guest.root("/bin/cat", FALLBACK_FILE).stdout)
    if leased.get("boot") != before:
        raise RuntimeError("The recovery record does not belong to the current guest boot")

    try:
        guest.root("/sbin/shutdown", "-r", "now", timeout=15)
    except subprocess.CalledProcessError as error:
        if error.returncode != 255:
            raise

    def rebooted():
        try:
            return boot_id() != before
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            return False

    await_condition(105, "The isolated guest did not reboot", rebooted)
    guest.connect()

    def record_cleared():
        try:
            guest.root("/bin/test", "!", "-e", FALLBACK_FILE)
        except subprocess.CalledProcessError:
            return False
        return True

    await_condition(28, "The old-boot recovery record was not discarded", record_cleared)
    now = int(guest.call("/bin/date", "+%s", capture_output=True, timeout=8).stdout.strip())
    if now >= leased["deadline"]:
        raise RuntimeError("The old record was not observed clearing before its deadline")
    guest.call("/usr/bin/curl", "--disable", "--noproxy", "*", "--silent", "--fail", "--output", "/dev/null",
               "--max-time", "6", f"https://{GUEST_PROBE_HOST}/", timeout=9)
    result = {"sha": source_sha(), "boot_changed": True, "record_cleared_before_deadline": True,
              "https_reachable": True}
    (output / "fallback-reboot.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


def verify_installed_service(guest):
    """The service directory belongs to root alone and the install record names the installed binary."""
    directory = "/Library/PrivilegedHelperTools"
    helper = f"{directory}/com.alwaysconnect.app.helper"
    receipt = "/Library/LaunchDaemons/com.alwaysconnect.app.helper.plist"
    with lifecycle_cases._product_failure("Could not read the guest service directory, signature or install record"):
        metadata = guest.root("/usr/bin/stat", "-f", "%Lp %u %HT", directory).stdout.split()
        installed = guest.root("/usr/bin/codesign", "-d", "--verbose=4", helper).stderr
        recorded = guest.root("/usr/bin/plutil", "-extract", "AlwaysConnectHelperCDHash",
                              "raw", "-o", "-", receipt).stdout.strip()
    code_hashes = re.findall(r"^CDHash=([a-f0-9]{40})$", installed, re.M)
    private_directory = metadata == ["700", "0", "Directory"]
    matches = len(code_hashes) == 1 and code_hashes[0] == recorded
    observed = {"private_directory_mode_0700": private_directory,
                "installed_cdhash_matches_receipt": matches}
    if not private_directory or not matches:
        raise lifecycle_cases.GuestCaseFailure("SEC-05", {
            "status": "fail", "observed": observed,
            "notes": "Expected a root-owned 0700 service directory and a matching installed CDHash",
        })
    return observed


def require_client_rejection(guest, check):
    """The background service must not answer a client with another signature."""
    try:
        guest.call(f"{guest.inputs}/system-check", check, timeout=12)
    except subprocess.CalledProcessError as error:
        # Exit 1 is an answer from the service. With exit 2 the check could not ask it.
        if error.returncode != 1:
            raise
        raise RuntimeError("The background service answered a client with another signature") from error


def case_svc_03(guest, _output):
    def rejected_peers():
        log = guest.root("/usr/bin/tail", "-n", "200", "/Library/Logs/AlwaysConnect/helper.log").stdout
        return sum("refused client" in line and "not the App signed like this service" in line
                   for line in log.splitlines())

    before = rejected_peers()
    require_client_rejection(guest, "verify-helper-rejection")
    await_condition(8, "The service did not record the unsigned client rejection", lambda: rejected_peers() > before)
    return {"ad_hoc_client_rejected": True, "logged_signature_rejection": True}


def uninstall_app(guest, output, *, before_uninstall=None):
    """Uninstall from the command line and compare what is left with the dry run's list."""
    def reported_actions(text):
        return [line.removeprefix("• remove ").removeprefix("the App ").strip()
                for line in text.splitlines() if line.startswith("• remove ")]

    candidate = Path(guest.inputs).name
    inputs = WORK / "input" / candidate
    with lifecycle_cases._product_failure("The uninstall dry run failed"):
        dry_run = guest.root("/bin/bash", "-c", (inputs / "uninstall-dry-run").read_text(), timeout=80).stdout
    if "dry-run done" not in dry_run:
        raise RuntimeError("Uninstall did not produce a completed dry-run plan")
    planned = [line.partition("[dry-run] rm -rf ")[2].strip() for line in dry_run.splitlines()
               if "[dry-run] rm -rf " in line]
    if "/Applications/AlwaysConnect.app" not in planned:
        raise RuntimeError("Uninstall dry run did not include the staged App")
    if before_uninstall is not None:
        before_uninstall()
    with lifecycle_cases._product_failure("The uninstall failed"):
        actual = guest.root("/bin/bash", "-c", (inputs / "uninstall-script").read_text(), timeout=80).stdout
    actions = reported_actions(actual)
    removed = [action for action in actions if action.startswith("/")]
    non_file = sorted(action for action in actions if not action.startswith("/"))
    planned_non_file = sorted(action for action in reported_actions(dry_run) if not action.startswith("/"))
    unexpected = sorted(set(removed) - set(planned))
    batch.write_report(output / "uninstall-observation.json",
                       {"planned": planned, "reported_removed": removed, "unexpected": unexpected,
                        "planned_non_file": planned_non_file, "reported_non_file": non_file})
    if unexpected:
        raise RuntimeError("Uninstall removed paths outside the dry-run plan")
    if non_file != planned_non_file:
        raise RuntimeError("Uninstall reported non-file actions outside the dry-run plan")
    home = guest.call("/bin/sh", "-c", 'printf "%s" "$HOME"', capture_output=True, timeout=8).stdout
    expected_gone = (
        "/Applications/AlwaysConnect.app",
        "/Library/PrivilegedHelperTools/com.alwaysconnect.app.helper",
        "/Library/LaunchDaemons/com.alwaysconnect.app.helper.plist",
        "/Library/LaunchDaemons/com.alwaysconnect.app.network-fallback.plist",
        "/Library/Application Support/AlwaysConnect/network-fallback",
        "/Library/Application Support/AlwaysConnect-proxy-engine",
        "/Library/Application Support/AlwaysConnect-hysteria-client",
        f"{home}/Library/Application Support/AlwaysConnect/control",
        *planned,
    )
    left = [path for path in dict.fromkeys(expected_gone) if not lifecycle_cases._file_absent(guest, path)]
    if left:
        raise RuntimeError(f"Uninstall left {', '.join(left)}")
    for label in ("system/com.alwaysconnect.app.helper", FALLBACK_JOB):
        try:
            guest.root("/bin/launchctl", "print", label)
        except subprocess.CalledProcessError as error:
            if "could not find service" not in error.stderr.casefold():
                raise
        else:
            raise RuntimeError("An AlwaysConnect job was still loaded after uninstall")
    lifecycle_cases._https(guest)
    anchor = guest.root("/sbin/pfctl", "-a", PROTECTION_ANCHOR, "-sr").stdout.strip()
    if anchor:
        raise RuntimeError("Uninstall did not clear the guest protection anchor")
    return {"dry_run_paths": len(planned), "removed_paths": len(removed), "app_and_service_removed": True,
            "fallback_removed": True, "https_reachable": True}


def _verify_active_uninstall_start(guest):
    lifecycle_cases._require(not lifecycle_cases._fallback_clean(guest), "The active fallback lease was lost")
    deadline = lifecycle_cases._lease(guest, lifecycle_cases._boot(guest))
    remaining = deadline - int(lifecycle_cases._guest_time(guest))
    lifecycle_cases._require(remaining >= 110, "Insufficient live guest fallback time for uninstall")

    reply = guest.call(guest.cli, "--json", "status", capture_output=True, timeout=8)
    status = json.loads(reply.stdout)
    split = status["split"]
    egress = status["egress"]
    lifecycle_cases._require(
        status["connection"]["state"] == "disconnected" and status["drop_protection"]["holding"] is False
        and split["proxy"] is True and split["proxy_running"] is True
        and egress["on"] is True and egress["active"] is True,
        "Proxy and exit protection were not active just before uninstall",
    )
    binary = "/Library/Application Support/AlwaysConnect-proxy-engine/bin/alwaysconnect-proxy"
    pids = guest.root("/usr/bin/pgrep", "-f", f"^{re.escape(binary)} run -c stdin( |$)").stdout.split()
    lifecycle_cases._require(len(pids) == 1 and pids[0].isdecimal(), "Expected one running managed proxy engine")
    lifecycle_cases._require(keychain_item_present(guest, "-a", "vault"),
                             "The synthetic keychain item was missing before uninstall")


def _verify_active_uninstall_cleanup(guest):
    support = lifecycle_cases.SUPPORT
    paths = {
        "host_network_record_absent": f"{support}/network-fallback/host-network.json",
        "fallback_directory_absent": f"{support}/network-fallback",
        "proxy_engine_bundle_absent": "/Library/Application Support/AlwaysConnect-proxy-engine",
        "hysteria_runtime_absent": "/Library/Application Support/AlwaysConnect-hysteria",
        "hysteria_bundle_absent": "/Library/Application Support/AlwaysConnect-hysteria-client",
        "legacy_hysteria_bundle_absent": "/Library/PrivilegedHelperTools/AlwaysConnect-hysteria",
    }
    observed = {name: lifecycle_cases._file_absent(guest, path) for name, path in paths.items()}
    for key, proc in (("proxy_engine_processes_absent", "alwaysconnect-proxy"),
                      ("hysteria_processes_absent", "hysteria")):
        try:
            guest.root("/usr/bin/pgrep", "-x", proc)
        except subprocess.CalledProcessError as error:
            if error.returncode != 1:
                raise RuntimeError(f"Could not enumerate guest {proc} processes") from error
            observed[key] = True
        else:
            observed[key] = False
    proxy_anchor = "com.apple/301.AlwaysConnectProxy"
    observed.update(
        protection_anchor_empty=not guest.root("/sbin/pfctl", "-a", PROTECTION_ANCHOR, "-sr").stdout.strip(),
        proxy_filter_empty=not guest.root("/sbin/pfctl", "-a", proxy_anchor, "-sr").stdout.strip(),
        proxy_redirect_empty=not guest.root("/sbin/pfctl", "-a", proxy_anchor, "-sn").stdout.strip(),
        # The uninstaller announces this removal before it tries and ignores a failure.
        keychain_items_absent=not keychain_item_present(guest),
    )
    if not all(observed.values()):
        raise lifecycle_cases.GuestCaseFailure("UNI-02", {
            "status": "fail", "observed": observed, "stop_clone": True,
            "notes": "An uninstall residue was observed in the guest",
        })
    return observed


def _reinstall(guest, output):
    """Install again on the cleaned guest and hold it to the installation criteria of SVC-01."""
    guest.installed_version = install(guest)
    with test_dns(guest, product_probe=True):
        service = run_case(guest, output.parent, "SVC-01")
    if service["status"] != "pass":
        raise lifecycle_cases.GuestCaseFailure("UNI-02", {
            "status": service["status"], "observed": {"install": service},
            "notes": f"The App installed after the uninstall failed SVC-01: {service.get('notes', '')}",
        })
    return {"app_version": guest.installed_version, "install": service["observed"]}


def case_uni_02(guest, output):
    case_id = "UNI-02"
    try:
        with test_dns(guest, product_probe=True), hysteria_vault(guest, allow_uninstalled=True):
            lifecycle_cases._require(lifecycle_cases._fallback_clean(guest), "The guest already has a fallback lease")
            with lifecycle_cases._observe_detached_case(guest, output, case_id):
                ready = output / "ready"
                wait_for_guest_case(guest, case_id, output / "exit-code", ready=ready)
                if not ready.is_file() or (output / "exit-code").is_file():
                    lifecycle_cases._guest_result(output, 1)
                    raise RuntimeError("The active fixture ended before uninstall")
                # Confirm the live prerequisites after the dry-run, before removing anything.
                uninstall = uninstall_app(guest, output, before_uninstall=lambda: _verify_active_uninstall_start(guest))
                (output / "uninstall-complete").touch()
                before = lifecycle_cases._guest_result(output, 30)
            after = _verify_active_uninstall_cleanup(guest)
        reinstalled = _reinstall(guest, output)
    except lifecycle_cases.GuestCaseFailure as error:
        error.stop_clone = True
        raise
    except (RuntimeError, OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        lost_link = isinstance(error, subprocess.CalledProcessError) and error.returncode == 255
        reason = str(error) if isinstance(error, RuntimeError) else type(error).__name__
        raise lifecycle_cases.GuestCaseFailure(case_id, {
            "status": "blocked" if lost_link else "fail", "stop_clone": True,
            "notes": f"The active uninstall and reinstall did not complete: {reason}",
        }) from error
    return {"before_uninstall": before, "live_guest_fallback": True, **uninstall, **after, "reinstalled": reinstalled}


def uninstall_test(guest, output):
    rejection = case_svc_03(guest, output)
    guest.call(*guest.runner, "fallback-abandon", f"{OUTPUT}/uninstall-armed", "150", timeout=15)
    guest.root("/bin/test", "-e", FALLBACK_FILE)
    result = uninstall_app(guest, output)
    batch.write_report(output / "uninstall.json", {"sha": source_sha(), **rejection, **result,
                                                "pending_fallback_removed": True})


def recover_test(guest, output):
    with test_dns(guest, product_probe=True):
        job = "system/com.alwaysconnect.app.helper"

        def service_pid():
            result = guest.root("/bin/launchctl", "print", job).stdout
            match = re.search(r"^\s+pid = (\d+)$", result, re.M)
            return match[1] if match else None

        def app_state():
            reply = guest.call(guest.cli, "status", "--json", timeout=10, capture_output=True)
            return json.loads(reply.stdout)

        def protection_is_running():
            try:
                status = app_state()
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                return False
            return status["split"]["proxy_running"] and status["egress"]["active"]

        def setting(name):
            reply = guest.call(guest.cli, "--json", "config", "get", name, capture_output=True, timeout=10)
            return json.loads(reply.stdout)["result"]["value"]

        launch_detached(guest, "recover", "recover-fixture.json")
        await_condition(30, "The guest did not start the recovery fixture", (output / "recover-ready").is_file)
        before = service_pid()
        if before is None:
            raise RuntimeError("The background service was idle before the restart test")
        guest.root("/bin/launchctl", "kickstart", "-k", job, timeout=15)
        await_condition(12, "No replacement background-service process appeared",
                        lambda: (pid := service_pid()) is not None and pid != before)
        await_condition(25, "The replacement service did not resume proxy and exit protection",
                        protection_is_running)
        (output / "recover-restarted").touch()
        await_condition(10, "The restarted service did not relay the unaffected route",
                        (output / "recover-restart-verified").is_file)

        guest.approve_app_authorization("recover")
        if setting("local.egress_enabled"):
            raise RuntimeError("Recover did not save exit protection as paused")

        def recovered():
            status = app_state()
            return (status["connection"]["state"] == "disconnected" and not status["drop_protection"]["holding"]
                    and not status["split"]["proxy_running"] and not status["egress"]["active"])

        await_condition(12, "Recover did not bring the guest back to direct networking with protection paused",
                        recovered)
        (output / "recover-observed").touch()
        done = output / "exit-code"
        await_condition(50, "The protected fixture did not recover after being re-enabled", done.is_file)
        if done.read_text().strip() != "0":
            raise RuntimeError(f"Exit protection did not recover. See {output / 'guest.log'}")
        guest.call("/usr/bin/curl", "--disable", "--noproxy", "*", "--silent", "--fail",
                   "--output", "/dev/null", "--max-time", "6", f"https://{GUEST_PROBE_HOST}/", timeout=9)
    result = {"sha": source_sha(), "system_authorization": True, "direct_https": True,
              "restored_after_service_restart": True, "paused_after_recovery": True,
              "enforced_after_enabling": True}
    (output / "recover.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


def ui_test(guest, output, *, diagnostics_only=False):
    home = guest.call("/bin/sh", "-c", 'printf "%s" "$HOME"', capture_output=True, timeout=8).stdout
    if not home.endswith("/vmtest"):
        raise RuntimeError("Expected the dedicated guest account's home directory")

    def find_label(screen, label, joined=False, row_y=None, region=None):
        rows = screen_text(screen, label if joined else None, region=region)
        return next((row for row in rows
                     if row["text"].strip().replace("...", "…") == label
                     and (row_y is None or abs(row["y"] - row_y) < 0.012)), None)

    def click_label(screen, label, joined=False, row_y=None):
        row = await_condition(9, f"Missing guest UI label {label}",
                              lambda: find_label(screen, label, joined, row_y))
        screen.click(round(row["x"] * screen.width), round(row["y"] * screen.height))

    def dialog_button(screen, *labels):
        rows = screen_text(screen)
        buttons = [row for row in rows if row["text"].strip() in labels]
        return max(buttons, key=lambda row: row["y"], default=None)

    def save_report(screen, filename):
        guest.call("/bin/test", "!", "-e", f"{home}/{filename}", timeout=8)
        await_condition(12, "The native diagnostics save dialog did not open",
                        lambda: dialog_button(screen, "Save", "存储", "保存"))
        screen.macro(filename.removesuffix(".txt"))
        location = find_label(screen, "Where:", joined=True)
        if location and find_label(screen, "Documents", joined=True, row_y=location["y"]):
            click_label(screen, "Documents", joined=True, row_y=location["y"])
            click_label(screen, "vmtest")
        if location:
            await_condition(8, "The save dialog did not select the guest home directory",
                            lambda: find_label(screen, "vmtest", joined=True, row_y=location["y"]))
        button = await_condition(8, "The native Save button was unavailable",
                                 lambda: dialog_button(screen, "Save", "存储", "保存"))
        (output / "save-name.png").write_bytes(screen.screenshot())
        screen.click(round(button["x"] * screen.width), round(button["y"] * screen.height))
        def saved_report():
            result = subprocess.run(guest.ssh_args("/bin/cat", f"{home}/{filename}"),
                                    text=True, capture_output=True, timeout=8)
            return result.stdout if result.returncode == 0 else None

        report = await_condition(14, "The guest save dialog did not produce its diagnostics file", saved_report)
        (output / "save-name.png").unlink()
        (output / filename).write_text(report)
        return report

    def checkup_complete(screen):
        rows = screen_text(screen)
        text = " ".join(row["text"] for row in rows).casefold()
        if not all(term in text for term in ("alwaysconnect", "devices on local networks")):
            # The summary line stays in view however many rows the page has.
            return re.search(r"\d+\s*项通过", text) is not None
        deny = next((row for row in rows if row["text"].strip().replace("’", "'") == "Don't Allow"), None)
        if deny is None:
            raise RuntimeError("The guest's local network permission dialog could not be dismissed")
        screen.click(round(deny["x"] * screen.width), round(deny["y"] * screen.height))
        return False

    def config(*args):
        reply = guest.call(guest.cli, "--json", "config", *args, capture_output=True, timeout=12)
        return json.loads(reply.stdout)["result"]

    def scroll_to(screen, label, *, up=False):
        top, bottom = screen.height * 22 // 100, screen.height * 83 // 100
        start, end = (bottom, top) if up else (top, bottom)
        for _ in range(4):
            if find_label(screen, label, joined=True):
                return
            # Scroll bars are always visible in the guest's settings test.
            screen.drag_down(screen.width - 17, start, end)
            time.sleep(0.6)
        raise RuntimeError(f"Could not scroll to {label}")

    def export_from_settings(screen, filename):
        scroll_to(screen, "诊断包")

        def export_button():
            row = find_label(screen, "诊断包", joined=True, region=(0, 0.08, 0.60, 0.88))
            if row is None:
                return None
            y = min(max(row["y"] - 0.02, 0), 0.96)
            return find_label(screen, "导出…", joined=True, row_y=row["y"], region=(0.63, y, 0.34, 0.04))

        button = await_condition(9, "Missing guest UI label 导出…", export_button)
        screen.click(round(button["x"] * screen.width), round(button["y"] * screen.height))
        return save_report(screen, filename)

    def checkup_lines(report):
        _, _, section = report.partition("\n[checkup] ")
        return [line for line in section.partition("\n[")[0].splitlines()[1:] if line]

    def share_preview(screen):
        def direct_rules():
            return config("get", "split.direct.rules")["value"]

        share = f"{home}/fixture-preview.toml"
        original_rules = direct_rules()
        file_rule = "full:vm-preview.example"
        config("set", "split.direct.rules", json.dumps([file_rule]))
        config("set", "tunnel_dns", json.dumps({"dns": {"primary": "192.0.2.53"}, "rules": []}))
        config("export", share)
        config("set", "split.direct.rules", json.dumps(original_rules))
        config("set", "tunnel_dns", json.dumps({"dns": {"primary": "198.51.100.53"}, "rules": []}))
        before = config("get", "tunnel_dns")["value"]

        click_label(screen, "通用")
        scroll_to(screen, "导入…")
        click_label(screen, "导入…", joined=True)
        if not find_label(screen, "fixture-preview", joined=True):
            click_label(screen, "Documents")
            click_label(screen, "vmtest")
        click_label(screen, "fixture-preview", joined=True)
        button = await_condition(8, "The native Open button was unavailable",
                                 lambda: dialog_button(screen, "Open", "打开"))
        screen.click(round(button["x"] * screen.width), round(button["y"] * screen.height))
        await_condition(15, "The shared configuration preview did not open",
                        lambda: find_label(screen, "导入配置"))
        cancel = await_condition(9, "The configuration preview did not show its Cancel button",
                                 lambda: find_label(screen, "取消", joined=True))
        click_label(screen, "导入", joined=True, row_y=cancel["y"])
        await_condition(10, "The import did not present its undo action",
                        lambda: find_label(screen, "撤销", joined=True))
        if config("get", "tunnel_dns")["value"] != before:
            raise RuntimeError("The settings preview replaced the existing DNS by default")
        if file_rule not in direct_rules():
            raise RuntimeError("The settings preview did not apply the selected direct rule")
        click_label(screen, "撤销", joined=True)
        await_condition(12, "Undo did not restore the original direct rules",
                        lambda: direct_rules() == original_rules)

    panel_filename, before_filename, checked_filename = UI_DIAGNOSTIC_REPORTS
    with (nullcontext() if diagnostics_only else test_dns(guest)):
        # Keep the first-run wizard out of this settings test.
        guest.call(*guest.runner, "reopen-ui", timeout=55)
        private_rule = "full:vm-diagnostic-marker.example"
        config("set", "split.direct.rules", json.dumps([private_rule]))
        with ExitStack() as console_sessions:
            def refresh_screen(screen):
                # AppKit modal transitions can stall a VNC framebuffer stream.
                # Reattach before inspecting each new UI state.
                screen.connection.close()
                connection, console_password = guest.console()
                connection.settimeout(4)
                screen.connect(console_sessions.enter_context(connection), console_password)

            def screen_text(screen, label=None, *, region=None):
                refresh_screen(screen)
                return screen.text(str(OCR), label, region=region)

            screen_connection, secret = guest.console()
            console_sessions.enter_context(screen_connection)
            screen = Console(screen_connection, secret)
            x, y = menu_button(guest)

            def panel():
                def footer():
                    return find_label(screen, "分流直连和断线保护", joined=True)

                if not footer():
                    screen.click(round(x * screen.width), round(y * screen.height))
                try:
                    return await_condition(8, "The disconnected guest panel did not open", footer)
                except RuntimeError:
                    (output / "panel-discovery.png").write_bytes(screen.screenshot())
                    raise

            def toolbar_button(label, offset):
                footer = panel()
                if (screen.width, screen.height) != (2048, 1536):
                    raise RuntimeError("The guest UI suite expects the baseline's 2048×1536 console")
                row_y = footer["y"] + 86 / screen.height
                row = find_label(screen, label, joined=True, row_y=row_y)
                if row is None:
                    # Vision can merge the compact labels with their icons.
                    # Distances here are pixels in the baseline's 2x display.
                    row = {"x": x - offset / screen.width, "y": row_y}
                screen.click(round(row["x"] * screen.width), round(row["y"] * screen.height))

            try:
                toolbar_button("诊断包", 98)
                overview = save_report(screen, panel_filename)
                if "导出时未体检" not in overview or "后台服务与 App 匹配：是" not in overview:
                    raise RuntimeError("The panel's diagnostics report did not capture the matching service")
                if diagnostics_only and checkup_lines(overview) != ["导出时未体检"]:
                    raise RuntimeError("The panel export has an incorrect pre-checkup section")
                toolbar_button("设置", 224)
                click_label(screen, "诊断")
                reports = {panel_filename: overview}
                if diagnostics_only:
                    before = export_from_settings(screen, before_filename)
                    if checkup_lines(before) != ["导出时未体检"]:
                        raise RuntimeError("The Settings export has an incorrect pre-checkup section")
                    reports[before_filename] = before
                    scroll_to(screen, "一键体检", up=True)
                click_label(screen, "一键体检")
                await_condition(25, "The guest Diagnostics page did not complete its checkup",
                                lambda: checkup_complete(screen))
                checked = export_from_settings(screen, checked_filename)
                if "导出时未体检" in checked or "helper.version：通过" not in checked:
                    raise RuntimeError("The exported Diagnostics page report omitted the completed checkup")
                reports[checked_filename] = checked
                if any(private_rule.split(":", 1)[1] in report for report in reports.values()):
                    raise RuntimeError("A UI diagnostics report included a private fixture rule")
                if diagnostics_only:
                    exports = {name: checkup_lines(report) for name, report in reports.items()}
                    if "- helper.version：通过" not in exports[checked_filename]:
                        raise RuntimeError("The Settings export lost the completed service version check result")
                    return {"export_checkup_lines": exports}
                share_preview(screen)
            except Exception:
                with suppress(OSError):
                    refresh_screen(screen)
                    (output / "ui-failure.png").write_bytes(screen.screenshot())
                raise
    result = {"sha": source_sha(), "panel_export": True, "settings_checkup_export": True,
              "sharing_kept_dns_by_default": True, "sharing_undo": True}
    (output / "ui.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result, indent=2))


def case_diag_11(guest, output):
    with lifecycle_cases._saved_guest_config(guest):
        return ui_test(guest, output, diagnostics_only=True)


def clone_mac(name):
    config = json.loads((WORK / "store" / "vms" / name / "config.json").read_text())
    mac = config["macAddress"].lower()
    if not re.fullmatch(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}", mac):
        raise RuntimeError(f"The clone has no usable MAC address: {mac!r}")
    return mac


@contextmanager
def _clone_lifecycle(source, name, *, prepared=None, keep_stopped=False, record_boot=None, install_app=True):
    batch.require_batch_parent()
    if not (WORK / "current-candidate").read_text().strip().startswith(source_sha() + "-"):
        raise RuntimeError("Stage a signed candidate from the current HEAD first")
    run = WORK / "runs" / name
    output = run / "output"
    output.mkdir(parents=True)
    log = run / "console.log"
    info = {"sha": source_sha(), "started_at": datetime.now(timezone.utc).isoformat()}
    created = False
    kept = False
    process = None
    network = None
    guest = None
    phase = "clone the source image"
    # Seconds per lifecycle phase, so batches can show where clone time goes.
    timings = {}
    phase_started = time.monotonic()

    def step(next_phase):
        nonlocal phase, phase_started
        now = time.monotonic()
        timings[phase] = round(timings.get(phase, 0) + now - phase_started, 1)
        phase, phase_started = next_phase, now

    try:
        tart("clone", source, name, timeout=120)
        created = True
        step("read clone resources")
        configured = json.loads(tart("get", name, "--format", "json", capture_output=True,
                                     timeout=8).stdout)
        # Starting up keeps a guest's processors busy; two guests may take up
        # to two thirds of the host's.
        processors = max(configured["CPU"], min(4, (os.cpu_count() or 0) // 3))
        info.update(cpu_count=processors, memory_mib=configured["Memory"])
        step("give the clone its own MAC address")
        tart("set", name, "--random-mac", "--cpu", str(processors), "--display", f"{display.PIXELS[0]}x{display.PIXELS[1]}px", timeout=30)
        mac = clone_mac(name)
        step("start the VM's userspace network")
        network = usernet.UserNetwork(WORK, run / "gvproxy.log", mac)
        network.__enter__()
        step("launch the clone")
        boot, extra = display.runner(TART, WORK)
        launch_cmd = [boot, "run", name, "--no-graphics", "--vnc-experimental",
                      "--no-audio", "--no-clipboard", "--no-usb-accessories",
                      *network.tart_arguments(),
                      f"--dir=input:{WORK / 'input'}:ro", f"--dir=output:{output}"]
        launch_env = os.environ | extra | {"TART_HOME": str(WORK / "store")}
        with log.open("w") as stream:
            boot_started = time.monotonic()
            process = subprocess.Popen(launch_cmd, stdout=stream, stderr=subprocess.STDOUT,
                                       pass_fds=(network.fd,), env=launch_env)
        if record_boot is not None:
            record_boot(name, None)
        guest = Guest(name, log, network.ssh_port)
        guest.vm_process = process
        guest.vm_launch_spec = {"cmd": launch_cmd, "env": launch_env, "network": network, "log": log}
        # Group runners mark where fixtures end and cases begin.
        guest.mark_phase = step
        step("guest SSH and identity")
        try:
            guest.connect()
        except RuntimeError:
            if clone_mac(name) != mac:
                raise RuntimeError("Tart changed the clone's MAC address at launch; "
                                   "the userspace network leased its address to the old one") from None
            raise
        if record_boot is not None:
            record_boot(name, time.monotonic() - boot_started)
        # Multiplex every subsequent short SSH call over one master connection
        # established before the desktop login burst, avoiding repeated sshd
        # banner exchanges (exit 255 / ConnectTimeout) during login & install.
        with guest.reuse_ssh():
            info["macos"] = guest.call("/usr/bin/sw_vers", "-productVersion", capture_output=True,
                                      timeout=8).stdout.strip()
            # Warm the shared ControlMaster synchronously and cache the UID
            # before spawning the parallel image_checks thread.
            guest.graphical_uid()
            step("guest graphical login")
            with ThreadPoolExecutor(max_workers=1) as checks:
                # The prepared App's signature and the worker digest need only
                # SSH, so they are read while the console login proceeds.
                image_checks = (checks.submit(candidate_pool.verify_prepared_image, guest, prepared)
                                if install_app and prepared is not None else None)
                guest.login()
                info["display"] = guest.display
                step("signed app and background service")
                try:
                    if not install_app:
                        info["verified_app_version"] = None
                    elif prepared is None:
                        info["verified_app_version"] = install(guest)
                    else:
                        info["verified_app_version"] = candidate_pool.verify_prepared_guest(
                            sys.modules[__name__], guest, prepared, image_checks)
                        info["fixture_certificate_preinstalled"] = guest.fixture_trusted is not None
                    guest.installed_version = info["verified_app_version"]
                    guest.prepared_candidate = source if prepared is not None else None
                    info["clone_source"] = "candidate image" if prepared is not None else "base image"
                except (RuntimeError, OSError, subprocess.SubprocessError):
                    with suppress(OSError, ValueError):
                        connection, secret = guest.console()
                        with connection:
                            (output / "installation-failure.png").write_bytes(Console(connection, secret).screenshot())
                    raise
            step("group fixtures")
            yield guest, output, process
            if keep_stopped:
                if process.poll() != 0:
                    raise RuntimeError("Only a cleanly stopped VM can become the prepared candidate")
                kept = True
            else:
                with suppress(subprocess.SubprocessError):
                    info["swap"] = guest.call("/usr/sbin/sysctl", "-n", "vm.swapusage",
                                              capture_output=True, timeout=8).stdout.strip()
    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as error:
        info["display"] = getattr(guest, "display", None)
        if phase in ("guest SSH and identity", "guest graphical login"):
            # Save only the disposable guest console. This is read-only and
            # does not relax the authenticated SSH identity checks.
            with suppress(OSError, ValueError, RuntimeError):
                connection, secret = guest.console()
                with connection:
                    connection.settimeout(4)
                    (output / ("ssh-readiness.png" if phase == "guest SSH and identity" else "graphical-login.png")).write_bytes(Console(connection, secret).screenshot())
        detail = str(error) if isinstance(error, GuestNetworkUnavailable) else type(error).__name__
        if phase in ("guest SSH and identity", "guest graphical login") and getattr(error, "__notes__", None):
            detail = error.__notes__[-1]
        if isinstance(error, subprocess.CalledProcessError):
            detail = _format_error_detail(error)
        info["failure"] = {"phase": phase, "detail": detail}
        error.add_note(f"{phase}: {detail} (runs/{name}/environment.json)")
        raise
    finally:
        active_process = guest.vm_process if guest is not None and guest.vm_process is not None else process
        if guest is not None and guest.address and active_process is not None and active_process.poll() is None:
            with suppress(OSError, RuntimeError, subprocess.SubprocessError):
                info["crash_reports"] = collect_crash_reports(guest, output)
        step("stop and delete the clone")
        try:
            if active_process is not None and active_process.poll() is None:
                try:
                    tart("stop", name, timeout=45)
                    active_process.wait(timeout=10)
                except (OSError, subprocess.SubprocessError):
                    with suppress(ProcessLookupError):
                        active_process.terminate()
                    try:
                        active_process.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        with suppress(ProcessLookupError):
                            active_process.kill()
                        active_process.wait(timeout=10)
            if network is not None:
                network.close()
            if created and not kept:
                tart("delete", name, timeout=60)
        finally:
            if network is not None:
                network.close()
            if log.is_file():
                log.write_text(re.sub(r"vnc://[^\s]+", "[console address]", log.read_text()))
            step("done")
            info["phase_seconds"] = timings
            (run / "environment.json").write_text(json.dumps(info, indent=2) + "\n")


def clone_test(test, *, candidate=None, fresh_base=False, record_boot=None, install_app=True):
    """Run the callback in a disposable clone, normally with the staged App ready."""
    prepared = None
    if candidate is not None and not fresh_base and install_app:
        prepared = candidate_pool.candidate_for_clone(sys.modules[__name__], candidate)
    source = BASE if prepared is None else candidate
    name = f"alwaysconnect-test-{uuid.uuid4().hex[:10]}"
    with _clone_lifecycle(source, name, prepared=prepared, record_boot=record_boot,
                          install_app=install_app) as (guest, output, _):
        test(guest, output)
    return output


def acceptance():
    cases = {
        "cli-proxy-dns": smoke,
        "proxy-startup": proxy_startup,
        "hysteria": hysteria_recovery,
        "proxy-doh": proxy_doh,
        "fallback": fallback,
        "fallback-reboot": fallback_reboot,
        "helper-signature-uninstall": uninstall_test,
        "recover": recover_test,
        "panel-settings-diagnostics": ui_test,
    }
    results = {"sha": source_sha(), "started_at": datetime.now(timezone.utc).isoformat(),
               "cases": {name: {"status": "pending"} for name in cases}}
    report = WORK / f"acceptance-{uuid.uuid4().hex[:10]}.json"
    for name, test in cases.items():
        try:
            output = clone_test(test)
            results["cases"][name] = {"status": "pass", "evidence": str(output.relative_to(WORK))}
        except GuestNetworkUnavailable as error:
            print(f"{name}: {error}", flush=True)
            results["cases"][name] = {"status": "blocked", "detail": str(error)}
            report.write_text(json.dumps(results, indent=2) + "\n")
            break
        except Exception as error:
            print(f"{name}: {error}", flush=True)
            results["cases"][name] = {"status": "fail", "detail": str(error)}
        report.write_text(json.dumps(results, indent=2) + "\n")
    print(f"Guest acceptance report: {report}")
    if any(value["status"] != "pass" for value in results["cases"].values()):
        raise RuntimeError("Guest acceptance did not pass")


CLONE_CASES = {
    "clone-smoke": smoke, "clone-fallback": fallback, "clone-proxy-startup": proxy_startup,
    "clone-reboot": fallback_reboot, "clone-doh": proxy_doh, "clone-uninstall": uninstall_test,
    "clone-recover": recover_test, "clone-ui": ui_test, "clone-hysteria": hysteria_recovery,
}


def dispatch_legacy(action):
    batch.require_batch_parent()
    with batch.lock(WORK / "automation.slot-1.lock", wait=True):
        if action == "clone-acceptance":
            acceptance()
        else:
            clone_test(CLONE_CASES[action])


def case_sec_04(guest, directory):
    launch_detached(guest, "case", f"{directory.name}/result.json", directory.name)
    ready = directory / "permissions-ready"
    done = directory / "exit-code"
    await_condition(30, "The guest did not stage its private files", lambda: ready.is_file() or done.is_file())
    fallback = {}
    if ready.is_file():
        files = {"deadline": FALLBACK_FILE, "fallback": str(Path(FALLBACK_FILE).parents[1])}
        try:
            for name, path in files.items():
                try:
                    raw = guest.root("/usr/bin/stat", "-f", "%u %Sp", path, timeout=6).stdout.strip()
                    fields = re.fullmatch(r"(\d+) ([-dbclps?][rwxstST-]{9})", raw)
                    fallback[name] = ({"uid": int(fields[1]), "mode": fields[2]} if fields
                                      else {"stat_error": "unexpected output"})
                except subprocess.SubprocessError as error:
                    fallback[name] = {"stat_error": type(error).__name__}
        finally:
            (directory / "permissions-checked").touch()
            batch.write_report(directory / "fallback-permissions.json", fallback)
    result = lifecycle_cases._guest_result(directory, 50)
    if not ready.is_file():
        raise RuntimeError("The guest did not publish its live-snapshot rendezvous")
    for name, expected in (("deadline", "-rw-------"), ("fallback", "drwx------")):
        if fallback[name] != {"uid": 0, "mode": expected}:
            raise RuntimeError(f"The {name} was not private and root-owned: {fallback[name]}")
    return {**result, "fallback_owner": "root", "fallback_mode": "0700", "deadline_mode": "0600"}


def prepare_idle_checkup(guest):
    # The macOS Local Network prompt belongs to the guest App. An SSH
    # probe can reach the router even before the App is allowed to probe it.
    with subprocess.Popen(guest.ssh_args(guest.cli, "--json", "checkup"),
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as probe:
        approved = False

        def completed():
            nonlocal approved
            if not approved:
                approved = guest.approve_local_network_prompt()
            return probe.poll() is not None

        try:
            await_condition(20, "The idle checkup preflight did not return", completed)
        finally:
            if probe.poll() is None:
                probe.terminate()
    if not approved:
        # The probe can be over before a busy host has read the screen. The
        # prompt stays, and the next checkup fails unless it is answered.
        with suppress(RuntimeError):
            approved = await_condition(10, "No local network prompt", guest.approve_local_network_prompt)
    return approved


CRASH_REPORT = re.compile(r"/[A-Za-z0-9/ ]+/DiagnosticReports/(?:AlwaysConnect|alwaysconnect|com\.alwaysconnect|JetsamEvent)"
                          r"[A-Za-z0-9 ._-]*\.ips")


def collect_crash_reports(guest, output):
    """Copy the product's crash and low-memory reports out before the clone is deleted.

    An App that dies in the middle of a case otherwise only shows up as a
    closed control channel. The reports stay in the local run directory.
    """
    # Only reports newer than this boot: the base image can hold older ones.
    found = guest.root("/bin/sh", "-c", "/usr/bin/find /Users/vmtest/Library/Logs/DiagnosticReports "
                       "/Library/Logs/DiagnosticReports -name '*.ips' -mmin -$(( ($(/bin/date +%s) - "
                       "$(/usr/sbin/sysctl -n kern.boottime | /usr/bin/sed 's/^{ sec = \\([0-9]*\\).*/\\1/')) / 60 + 1 )) "
                       "2>/dev/null || true", timeout=10).stdout.splitlines()
    names = []
    for path in filter(CRASH_REPORT.fullmatch, found):
        name = path.rsplit("/", 1)[1]
        (output / name).write_text(guest.root("/bin/cat", path, timeout=15).stdout)
        names.append(name)
    if names:
        print(f"Collected {len(names)} crash report(s) from {guest.name}: {', '.join(names)}", flush=True)
    return names


def provision_fault_worker(guest):
    """Install the reviewed worker only in this disposable guest."""
    if guest.prepared_candidate:
        # The prepared clone's identity and worker digest were verified
        # before it entered the case runner.
        return
    directory = "/private/var/root/alwaysconnect-vm-tests"
    worker = f"{directory}/faults.rb"
    source = f"{guest.inputs}/scripts/vm-tests/faults.rb"
    candidate = Path(guest.inputs).name
    expected = hashlib.sha256((WORK / "input" / candidate / "scripts/vm-tests/faults.rb").read_bytes()).hexdigest()
    guest.root("/bin/mkdir", "-m", "0700", directory)
    guest.root("/usr/bin/install", "-m", "0600", "-o", "root", "-g", "wheel", source, worker)
    actual = guest.root("/usr/bin/shasum", "-a", "256", worker).stdout.split()[0]
    if actual != expected:
        raise RuntimeError("The root-private guest worker differs from the staged script")
    policy = f"vmtest ALL=(root) NOPASSWD: /usr/bin/ruby {worker} --inspect *, /usr/bin/ruby {worker} --worker *\n"
    private_policy = f"{directory}/sudoers"
    payload = base64.b64encode(policy.encode()).decode()
    guest.root("/bin/sh", "-c", 'umask 077; printf %s "$1" | /usr/bin/base64 -D > "$2"',
               "sh", payload, private_policy)
    guest.root("/usr/sbin/visudo", "-cf", private_policy)
    guest.root("/usr/bin/install", "-m", "0440", "-o", "root", "-g", "wheel",
               private_policy, "/private/etc/sudoers.d/alwaysconnect-vm-faults")


FIXTURE_SECRETS = (CSTP_KEYCHAIN_PASSWORD, CSTP_FIXTURE_PASSWORD, "synthetic-vm-password")


def first_failure(error):
    """What stopped the case, when undoing its fixtures failed as well (DESIGN §180).

    The error of a cleanup step replaces the one that ended the case, which stays
    behind it as its context."""
    def from_cleanup(item):
        return any(Path(frame.filename).name == "contextlib.py" and frame.name in ("__exit__", "_exit_wrapper")
                   for frame in traceback.extract_tb(item.__traceback__))

    while error.__context__ is not None and from_cleanup(error):
        error = error.__context__
    return error


def observe_host_case(host_case, guest, case_dir):
    cleanup = None
    try:
        return host_case(guest, case_dir)
    except Exception as error:
        first = first_failure(error)
        if first is error:
            raise
        cleanup = failure_report(error)
    first.cleanup_failure = cleanup
    raise first


def failure_report(error):
    """What stopped a case: where, which command, its exit and last output.

    The clone's own files are deleted with it; this goes into the batch report."""
    secrets = list(FIXTURE_SECRETS)
    with suppress(OSError):
        secrets.append(password())

    def shown(value, limit):
        text = value.decode(errors="replace") if isinstance(value, bytes) else str(value or "")
        for secret in secrets:
            text = text.replace(secret, "***")
        return text.strip()[-limit:]

    frames = [f"{Path(frame.filename).name}:{frame.lineno} {frame.name}"
              for frame in traceback.extract_tb(error.__traceback__)]
    report = {"error": type(error).__name__, "at": frames[-8:]}
    if isinstance(error, (subprocess.CalledProcessError, subprocess.TimeoutExpired)):
        command = error.cmd if isinstance(error.cmd, (list, tuple)) else [error.cmd]
        report["command"] = shown(" ".join(map(str, command)), 600)
        report["exit"] = getattr(error, "returncode", None)
        report["stdout"] = shown(error.stdout, 600)
        report["stderr"] = shown(error.stderr, 600)
    else:
        report["message"] = shown(error, 600)
    if getattr(error, "cleanup_failure", None):
        report["cleanup_failure"] = error.cleanup_failure
    return report


def run_case(guest, output, case_id, dns_control=None):
    case_dir = output / case_id
    case_dir.mkdir()
    guest.evidence_dir = case_dir
    method = "case_" + case_id.lower().replace("-", "_")
    host_case = next((getattr(module, method) for module in
                      (protection_cases, lifecycle_cases, startup_cases, cli_extra_cases, service_cases,
                       release_recovery_cases, sharing_cases, connected_cases, chaos_cases, env_time_soak_cases,
                       cisco_import_cases, dns_picker_cases, security_cases, proxy_input_cases,
                       quality_system_cases, quality_ui_cases, ui_flow_cases, ui_settings_cases, ui_front_cases,
                       no_real_mac_cases, skywalk_cases)
                      if hasattr(module, method)), globals().get(method))
    if host_case is not None:
        attachments = ()
        if case_id == "DNS-23":
            attachments = ("dns-picker.png", "dns-picker-failure.png")
        if case_id == "CHAOS-01":
            attachments = ("chaos-config.json", "chaos-failure.json", "result.json")
        if case_id == "OWN-TUN-30":
            attachments = ("panel-proxy-warning.png", "result.json")
        if case_id == "DROP-23":
            attachments = ("skywalk-experiment.json",)
        if case_id == "DIAG-11":
            attachments = (*UI_DIAGNOSTIC_REPORTS, "panel-discovery.png", "save-name.png", "ui-failure.png")
        quality_case = any(hasattr(module, method) for module in (quality_system_cases, quality_ui_cases, ui_flow_cases, ui_settings_cases, ui_front_cases))
        if quality_case:
            attachments = ("quality-observation.json", "quality-ui.png", "result.json",
                           "previous/result.json", "candidate/result.json", "front-trace.json", "row-click.json",
                           *(f"row-click-{name}.png" for name in ("before", "after", "later", "end")))

        def evidence_paths(*names):
            steps = sorted(path.name for path in case_dir.glob("step-*.png"))
            return [str((case_dir / name).relative_to(WORK)) for name in (*names, *attachments, *steps)
                    if (case_dir / name).is_file()]

        def capture_quality_failure():
            if (any(hasattr(module, method) for module in (quality_ui_cases, ui_flow_cases, ui_settings_cases, ui_front_cases))
                    and not (case_dir / "quality-ui.png").is_file()):
                with suppress(OSError, ValueError, RuntimeError, subprocess.SubprocessError):
                    with quality_ui_cases.GuestUI(guest).screen() as screen:
                        (case_dir / "quality-ui.png").write_bytes(screen.screenshot())

        try:
            with (test_env_marker(guest) if case_id in GRAPHICAL_UPDATE_CASES else nullcontext()):
                observed = observe_host_case(host_case, guest, case_dir)
        except RuntimeError as error:
            capture_quality_failure()
            leftover = getattr(error, "cleanup_failure", None)
            extra = {"cleanup_failure": leftover} if leftover else {}
            unsettled = (case_dir / "heartbeat").is_file() and not (case_dir / "exit-code").is_file()
            # A failed fallback test may leave a stopped App, altered settings,
            # or an armed deadline. Preserve the evidence and retire the clone.
            stop_clone = (unsettled or bool(leftover) or case_id in service_cases.ISOLATED or
                          case_id in ("FB-01", "FB-03", "FB-06", "RUN-08", "DROP-13"))
            evidence = evidence_paths("result.json", "panel-not-open.png", "panel-observation.json", "fallback-observation.json",
                                      "uninstall-observation.json", "snapshot-permissions.json",
                                      "fallback-permissions.json", "disconnect-trace.json",
                                      "service-observation.json", "route-observation.json", "run-observation.json",
                                      "link-restored-approved", "run-returned-approved")
            if isinstance(error, lifecycle_cases.GuestCaseFailure):
                return {"status": error.status, "notes": str(error)[:250], "observed": error.observed,
                        "stop_clone": stop_clone or error.stop_clone, "evidence": evidence, **extra}
            return {"status": "fail", "notes": str(error)[:250], "stop_clone": stop_clone, "evidence": evidence, **extra}
        except (subprocess.SubprocessError, OSError, ValueError) as error:
            if case_id not in service_cases.ISOLATED and not case_id.startswith("CSTART-") and not quality_case:
                raise
            capture_quality_failure()
            if isinstance(error, subprocess.CalledProcessError):
                detail = f"Guest command exited {error.returncode}"
            elif isinstance(error, (subprocess.TimeoutExpired, TimeoutError)):
                detail = "Guest command did not finish in its time limit"
            else:
                detail = f"Guest UI or command observation failed ({type(error).__name__})"
            return {"status": "blocked", "notes": detail, "stop_clone": True,
                    "evidence": evidence_paths("result.json", "service-observation.json",
                                               "route-observation.json", "run-observation.json")}
        if not isinstance(observed, dict) or not observed:
            raise RuntimeError(f"{case_id} did not return observed evidence")
        path = case_dir / "host-observed.json"
        batch.write_report(path, observed)
        return {"status": "pass", "observed": observed, "evidence": evidence_paths(path.name)}
    network_permission = (prepare_idle_checkup(guest)
                          if case_id in ("DIAG-01", "DIAG-05", "DIAG-12", "OBS-01") or case_id in OWN_TUN_CASES
                          else None)
    with ExitStack() as cleanup:
        if case_id in GRAPHICAL_UPDATE_CASES:
            cleanup.enter_context(test_env_marker(guest))
        if case_id in ("OBS-02", "OBS-06", "OBS-07", "OBS-09"):
            try:
                cleanup.enter_context(lifecycle_cases._seeded_hold_account(guest))
                if case_id in ("OBS-02", "OBS-07"):
                    # A protected login needs a gateway address it has seen before.
                    startup_cases.seed_gateway_cache(guest, "192.0.2.29")
                    cleanup.callback(guest.root, "/bin/rm", "-f", f"{protection_cases.SUPPORT}/login-gateway-cache.json")
                if case_id in ("OBS-06", "OBS-07", "OBS-09"):
                    guest.graphical_call("/usr/bin/security", "add-generic-password", "-s", "com.alwaysconnect.app",
                                         "-a", "vault", "-w", json.dumps({"vm-fixture@account": "synthetic-vm-password"}),
                                         "-T", batch.APP_EXECUTABLE)
                    cleanup.callback(
                        guest.graphical_call, "/bin/sh", "-c",
                        '/usr/bin/security delete-generic-password -s com.alwaysconnect.app -a vault >/dev/null 2>&1 || true',
                    )
            except subprocess.CalledProcessError as error:
                return {"status": "blocked", "notes": f"The guest login fixture could not be prepared (exit {error.returncode})"}
        if case_id == "TUN-09":
            cleanup.enter_context(legacy_proxy_route(guest))
        if case_id == "DIAG-12":
            cleanup.enter_context(test_dns(guest))
        if case_id in ("DNS-17", "PRX-26"):
            # Keep the verified baseline resolver available during guarded rollback.
            # The replacement peer listens on a separate guest-only address.
            baseline = cleanup.enter_context(test_dns(guest, product_probe=True,
                                                      control_dir=dns_control if case_id == "PRX-26" else None))
            guest.root("/sbin/ifconfig", "en0", "alias", DNS_SWITCH_ADDRESS, "netmask", "255.255.255.255")
            cleanup.callback(guest.root, "/sbin/ifconfig", "en0", "-alias", DNS_SWITCH_ADDRESS)
            cleanup.enter_context(launch_dns_peer(guest, DNS_SWITCH_JOB, DNS_SWITCH_ADDRESS,
                                                  baseline, f"{OUTPUT}/{case_id}"))
        if case_id == "HY-05":
            cleanup.enter_context(test_dns(guest))
            cleanup.enter_context(hysteria_vault(guest))
        if case_id == "EGR-21":
            cleanup.enter_context(test_dns(guest, product_probe=True))
            trust_fixture_certificate(guest)
        if case_id in ("PRX-01", "PRX-02", "PRX-06", "PRX-14", "PRX-26", "IMM-01", "IMM-03", "EGR-04", "EGR-06", "EGR-08",
                       *DIRECT_COUNTER_CASES):
            cleanup.enter_context(direct_origin(guest, case_id))
        if case_id in OWN_TUN_CASES:
            cleanup.enter_context(own_tunnel_fixture(guest, case_dir, case_id))
        if case_id in GRAPHICAL_UPDATE_CASES:
            cleanup.enter_context(test_env_marker(guest))
        arguments = (case_id, dns_control) if dns_control else (case_id,)
        if case_id == "PRX-09":
            injection_error = launch_proxy_startup(guest, case_dir, arguments)
            if injection_error:
                path = case_dir / "result.json"
                evidence = {"status": "inject-failed", "notes": injection_error}
                batch.write_report(path, evidence)
                return {**evidence, "evidence": [str(path.relative_to(WORK))]}
        else:
            launch_detached(guest, "case", f"{case_id}/result.json", *arguments,
                            graphical=case_id in GUI_KEYCHAIN_CASES or case_id in GRAPHICAL_UPDATE_CASES or case_id == "SEC-09")
        try:
            wait_for_guest_case(guest, case_id, case_dir / "exit-code")
        finally:
            if case_id in ("PRX-26", "PRX-27"):
                guest.connect(same_boot=True)
    status = int((case_dir / "exit-code").read_text())
    path = case_dir / "result.json"
    if not path.is_file():
        raise RuntimeError(f"{case_id} runner exited {status} without evidence")
    evidence = json.loads(path.read_text())
    if case_id in GRAPHICAL_UPDATE_CASES or case_id == "SEC-09":
        # These cases reopen the signed App with private catalogue or feed settings.
        # Later cases use a clean clone with production defaults.
        evidence["stop_clone"] = True
    if network_permission is not None:
        evidence.setdefault("observed", {})["local_network_prompt_approved"] = network_permission
    if ((status == 0) != (evidence["status"] in ("pass", "not-run"))
            or evidence["status"] not in ("pass", "fail", "blocked", "not-run", "inject-failed")):
        raise RuntimeError(f"{case_id} runner exit and evidence disagree")
    if evidence["status"] == "fail" and not evidence.get("stop_clone"):
        try:
            guest.call(guest.cli, "version", capture_output=True, timeout=8)
        except subprocess.CalledProcessError as error:
            if error.returncode != 3:
                raise
            observed = evidence["observed"] = evidence.get("observed") or {}
            observed["control_available_after_case"] = False
            evidence["stop_clone"] = True
    if case_id == "CLI-02" and evidence["status"] == "pass":
        version = guest.call("/bin/cat", f"{guest.inputs}/app-version", capture_output=True, timeout=8).stdout.strip()
        if evidence["observed"]["cli_version"] != version or guest.installed_version != version:
            evidence.update(status="fail", notes="CLI, installed and staged versions differ")
        evidence["observed"]["archive_version"] = version
    if case_id == "SVC-01" and evidence["status"] == "pass":
        evidence["observed"]["installed_archive_verified"] = True
    if case_id == "RUN-01" and evidence["status"] == "pass":
        pending = guest.root("/bin/sh", "-c", 'if test -e "$1"; then printf pending; fi', "sh",
                             FALLBACK_FILE).stdout.strip()
        if pending:
            evidence.update(status="fail", notes="Deadline record remains after run returned")
        else:
            evidence["observed"]["fallback_deadline_removed"] = True
    evidence["evidence"] = [str(path.relative_to(WORK))]
    if case_id in ("EGR-04", "EGR-06", "EGR-08") and (case_dir / "origin-events.jsonl").is_file():
        evidence["evidence"].append(str((case_dir / "origin-events.jsonl").relative_to(WORK)))
    if case_id == "DNS-17" and (case_dir / "dns-queries.jsonl").is_file():
        evidence["evidence"].append(str((case_dir / "dns-queries.jsonl").relative_to(WORK)))
    if case_id == "PRX-09" and (case_dir / "startup-dns-released").is_file():
        evidence["evidence"].append(str((case_dir / "startup-dns-released").relative_to(WORK)))
        if (case_dir / "panel-not-open.png").is_file():
            evidence["evidence"].append(str((case_dir / "panel-not-open.png").relative_to(WORK)))
    if evidence["status"] == "inject-failed" and (output / "faults.jsonl").is_file():
        evidence["evidence"].append(str((output / "faults.jsonl").relative_to(WORK)))
    if case_id == "HY-02":
        record_hysteria_outage_reason(guest, evidence)
        reason_path = case_dir / "outage-evidence.json"
        evidence["evidence"].append(str(reason_path.relative_to(WORK)))
        batch.write_report(reason_path, evidence)
    return evidence


def next_clone_cases(pending, rows, isolated, *, split_base=False):
    """The pending cases the next clone runs, in order.

    An isolated case runs alone. With split_base (the batch clones from a
    prepared candidate image), fresh-base cases never share a clone with
    cases that use the image: they keep a clone of the base image with a full
    install, because the install path is what they test.
    """
    if pending[0] in isolated:
        return pending[:1]
    boundary = next((i for i, case_id in enumerate(pending) if case_id in isolated), len(pending))
    if split_base:
        base = rows[pending[0]].get("isolation") == "fresh-base"
        boundary = next((i for i, case_id in enumerate(pending[:boundary])
                         if (rows[case_id].get("isolation") == "fresh-base") != base), boundary)
    return pending[:max(1, boundary)]


def run_group(group, rows, *, record_boot=None, candidate=None, fresh_base=False, checkpoint=None,
              cancelled=None, defer_busy=None, prior_attempts=None):
    """Run a group's cases; cancelled() stops it before the next case or clone (results discarded by the caller)."""
    cancelled = cancelled or (lambda: False)
    report = {"guest_macos": None, "cases": {
        case["id"]: {"group": group, "priority": case["priority"], "status": "not-run", "attempts": []}
        for case in rows
    }}
    if prior_attempts:
        for case_id, previous in prior_attempts.items():
            if case_id in report["cases"]:
                report["cases"][case_id]["attempts"] = list(previous)
    pending = [case["id"] for case in rows if case.get("harness") == "batch"]
    for case in rows:
        if case.get("harness") != "batch":
            report["cases"][case["id"]]["notes"] = "No individual batch entry"
    if not pending:
        return report
    fault_case_ids = {"DNS-17", "EGR-14", "EGR-21", "FB-07", "GEO-02", "HY-04", "HY-05", "PRX-14",
                      "PUB-06", "UPD-02", "TRJ-03", "NQ-02", "SYS-02", "LAN-03", "SLP-03", "TIME-05"}
    # A fresh-base case may consume the guest (uninstall, recovery), so it
    # never shares its clone with the cases after it. Smoke deliberately
    # runs on one clone and orders such cases last.
    isolated = ISOLATED_CASES | OWN_TUN_CASES | service_cases.ISOLATED | quality_system_cases.PERFORMANCE_CASES | {
        row["id"] for row in rows
        if row["isolation"] == "fresh-base" and group != "smoke"
        or group in ("utun", "diagnostics", "fallback", "network-faults", "protection", "startup")
        and row["isolation"] == "fresh-clone"
        # The gateway fixture brings its own DNS peer and refuses a shared one.
        or "own_cstp" in row["requires"]
    }
    by_id = {row["id"]: row for row in rows}
    deferred = []
    deferred_busy = []
    retry_needed = {}

    def on_clone(guest, output, selected):
        report["guest_macos"] = guest.call("/usr/bin/sw_vers", "-productVersion",
                                          capture_output=True, timeout=8).stdout.strip()
        with ExitStack() as cleanup:
            dns_control = None
            declared_fixtures = (not service_cases.ISOLATED.isdisjoint(selected) or
                                 any(case_id in {"DROP-13", "OD-02", "CLI-11", "PRX-16", "PRX-26", "PRX-27", "PRX-28",
                                                 "RUN-18", "EGR-16", "EGR-17", "TRF-02", "UI-03", "NQ-03"} for case_id in selected))
            if declared_fixtures:
                dns_control = cleanup.enter_context(regression_guest.prepare_fixtures(
                    sys.modules[__name__], guest, [row for row in rows if row["id"] in selected]))
            if not declared_fixtures and any(case_id in fault_case_ids for case_id in selected):
                provision_fault_worker(guest)
            if not declared_fixtures and group == "dns":
                dns_control = guest.call("/usr/bin/mktemp", "-d", "/tmp/alwaysconnect-dns.XXXXXXXX",
                                         capture_output=True, timeout=8).stdout.strip()
                if not re.fullmatch(r"/tmp/alwaysconnect-dns\.[A-Za-z0-9]{8}", dns_control):
                    raise RuntimeError("Expected a dedicated guest DNS fixture directory")
            if declared_fixtures:
                pass
            elif len(selected) == 1 and "own_cstp" in by_id[selected[0]]["requires"]:
                # The isolated CSTP cases install their own controlled DNS.
                probe_guest_https(guest, GUEST_PROBE_HOST, use_system_dns=True)
            elif group in ("smoke", "cli-run", "proxy", "egress", "reroute", "dns", "hysteria", "sharing-diag"):
                cleanup.enter_context(test_dns(guest, product_probe=group in ("smoke", "cli-run"),
                                               control_dir=dns_control))
                if group not in ("cli-run", "sharing-diag") or "DIAG-12" in selected:
                    trust_fixture_certificate(guest)
                if group == "hysteria":
                    cleanup.enter_context(hysteria_vault(guest, include_rejections="HY-03" in selected))
            elif group in ("utun", "diagnostics", "split-proxy"):
                dns_control = cleanup.enter_context(regression_guest.prepare_fixtures(
                    sys.modules[__name__], guest, [row for row in rows if row["id"] in selected]))
            elif selected == ["GEO-01"]:
                # Keep its guarded preflight and final HTTPS check on the
                # same certificate-verified address through the guest DNS peer.
                cleanup.enter_context(test_dns(guest))
            else:
                probe_guest_https(guest, GUEST_PROBE_HOST, use_system_dns=True)
            guest.mark_phase("cases")
            for index, case_id in enumerate(selected):
                if cancelled():
                    break
                load_mon = host_load.active()
                load_wait = (
                    load_mon.wait_until_calm(case_id=case_id, cancelled=cancelled)
                    if load_mon is not None else 0.0
                )
                if cancelled():
                    break
                started = batch.now()
                try:
                    evidence = run_case(guest, output, case_id, dns_control)
                except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as error:
                    # The worker log keeps why the case gave no evidence.
                    traceback.print_exc()
                    if isinstance(error, subprocess.CalledProcessError) and error.stderr:
                        print(f"stderr ({case_id}): {error.stderr.strip()[:400]}", flush=True)
                    detail = _format_error_detail(error)
                    evidence = {"status": "blocked", "notes": f"Guest runner could not return reliable evidence: {detail}"[:250]}
                except Exception as error:
                    traceback.print_exc()
                    detail = f"{type(error).__name__}: {error}"[:180]
                    evidence = {"status": "fail", "notes": f"Unexpected harness error ({detail})"}
                item = report["cases"][case_id]
                if evidence["status"] == "not-run":
                    item["notes"] = evidence.get("notes", "No exact automation entry")
                else:
                    ended = batch.now()
                    extra_wait = {"host_load_wait_seconds": load_wait} if load_wait > 0 else {}
                    attempt = {"clone": guest.name, "started_at": started, "ended_at": ended, **extra_wait, **evidence}
                    if evidence["status"] in host_connectivity.FAILURE_STATUSES and not evidence.get("dirty_cleanup"):
                        conn = host_connectivity.active()
                        outage = conn.classify_failure(started, ended) if conn is not None else None
                        if outage is not None:
                            attempt = host_connectivity.annotate_host_offline(attempt, outage)
                        elif load_mon is not None:
                            sleep_ev = load_mon.classify_sleep_failure(attempt, started, ended)
                            if sleep_ev is not None:
                                attempt = host_load.annotate_host_sleep(attempt, sleep_ev)
                            else:
                                spike = load_mon.classify_timeout_failure(attempt, started, ended)
                                if spike is not None:
                                    attempt = host_load.annotate_host_busy(attempt, spike)
                    item["attempts"].append(attempt)
                    action, final_status, notes, env_reason = host_connectivity.decide_outcome(item["attempts"])
                    if action in ("retry_host_offline", "retry_product"):
                        retry_needed[case_id] = (action == "retry_host_offline")
                        item["status"] = "blocked" if action == "retry_host_offline" else evidence["status"]
                        if notes is not None:
                            item["notes"] = notes
                    elif action in ("defer_host_busy", "defer_host_sleep"):
                        if load_mon is not None:
                            if action == "defer_host_sleep":
                                load_mon.record_sleep_rerun(case_id)
                            else:
                                load_mon.record_busy_rerun(case_id)
                        retry_needed.pop(case_id, None)
                        if defer_busy is not None:
                            item["status"] = "not-run"
                            item["notes"] = notes
                            item["env_reason"] = env_reason
                            defer_busy(by_id[case_id], list(item["attempts"]))
                        else:
                            deferred_busy.append(case_id)
                    else:
                        retry_needed.pop(case_id, None)
                        item["status"] = final_status
                        if notes is not None:
                            item["notes"] = notes
                        if env_reason is not None:
                            item["env_reason"] = env_reason
                        else:
                            item.pop("env_reason", None)
                        if checkpoint is not None:
                            checkpoint({"guest_macos": report["guest_macos"], "cases": {case_id: item}})
                if case_id in service_cases.ISOLATED or evidence.get("stop_clone") or evidence["status"] in ("blocked", "inject-failed"):
                    if group != "smoke":
                        deferred.extend(selected[index + 1:])
                    break

    # A retired clone may have run a single case. Start the unattempted
    # cases on a fresh clone, with at most two product attempts plus bounded
    # automatic re-runs when the host itself went offline or busy.
    max_rounds = (2 + host_connectivity.MAX_HOST_OFFLINE_RETRIES + host_connectivity.MAX_HOST_BUSY_RERUNS) * (
        1 if group == "smoke" else max(1, len(pending))
    )
    for _ in range(max_rounds):
        if not pending and deferred_busy and not cancelled():
            busy_id = deferred_busy.pop(0)
            load_mon = host_load.active()
            if load_mon is not None:
                load_mon.wait_until_calm(case_id=busy_id, cancelled=cancelled)
            if cancelled():
                break
            pending = [busy_id]
        if not pending or cancelled():
            break
        selected = next_clone_cases(pending, by_id, isolated, split_base=candidate is not None and not fresh_base)
        queued = pending[len(selected):]
        clone_started = batch.now()
        try:
            clone_test(lambda guest, output: on_clone(guest, output, selected), candidate=candidate,
                       fresh_base=fresh_base or any(by_id[case_id].get("isolation") == "fresh-base"
                                                    for case_id in selected),
                       record_boot=record_boot,
                       install_app=not (len(selected) == 1 and selected[0] in
                                        quality_system_cases.PERFORMANCE_CASES | {"UPD-03", "UPD-05", "MIG-05", "MIG-06", "MIG-07", "PERF-01", "DROP-23"}))
        except Exception as error:
            notes = getattr(error, "__notes__", [])
            # The worker log keeps where clone setup or teardown failed.
            traceback.print_exc()
            clone_ended = batch.now()
            conn = host_connectivity.active()
            outage = conn.classify_failure(clone_started, clone_ended) if conn is not None else None
            requeue_offline = []
            for case_id in selected:
                item = report["cases"][case_id]
                if item["status"] in ("not-run", "pass"):
                    blocked = notes[-1] if notes else f"Clone setup or cleanup failed ({type(error).__name__})"
                    if outage is not None:
                        attempt = host_connectivity.annotate_host_offline(
                            {"clone": None, "status": "blocked", "started_at": clone_started,
                             "ended_at": clone_ended, "notes": blocked},
                            outage,
                        )
                        item["attempts"].append(attempt)
                        action, final_status, env_notes, env_reason = host_connectivity.decide_outcome(item["attempts"])
                        if action == "retry_host_offline":
                            requeue_offline.append(case_id)
                            continue
                        item.update(status=final_status, notes=env_notes, env_reason=env_reason)
                    else:
                        item.update(status="blocked", notes=blocked)
                if checkpoint is not None:
                    checkpoint({"cases": {case_id: item}})
            if requeue_offline and conn is not None:
                conn.wait_until_online(cancelled=cancelled)
            pending = queued + requeue_offline
            deferred.clear()
            continue
        retrying = [case_id for case_id in selected if case_id not in deferred and case_id in retry_needed]
        need_online_wait = any(retry_needed.pop(case_id, False) for case_id in retrying)
        if need_online_wait:
            conn = host_connectivity.active()
            if conn is not None:
                conn.wait_until_online(cancelled=cancelled)
        pending = queued + retrying + deferred
        deferred.clear()
    return report


def run_regression_unit(unit, *, candidate, record_boot, checkpoint, cancelled=None,
                        defer_busy=None, prior_attempts=None):
    return regression_guest.run(sys.modules[__name__], unit, candidate=candidate,
                                record_boot=record_boot, checkpoint=checkpoint, cancelled=cancelled,
                                defer_busy=defer_busy, prior_attempts=prior_attempts)


def main():
    if sys.argv[1:2] == ["schedule"]:
        os.umask(0o077)
        return scheduled.main(sys.modules[__name__], sys.argv[2:])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("stage", "batch", "regress", "schedule", "cleanup", "_batch-worker", "_legacy-worker",
                                           "_interrupt-worker",
                                           "clone-acceptance", *CLONE_CASES))
    regression_cli.options(parser)
    parser.add_argument("--groups", nargs="+")
    parser.add_argument("--slots", choices=(1, 2), type=int, default=2)
    parser.add_argument("--case", nargs="+", help="select registered guest cases: one for batch, any number for regress run")
    regress_mode = parser.add_mutually_exclusive_group()
    regress_mode.add_argument("--all", dest="regress_mode", action="store_const", const="all",
                              help="regress: schedule every registered guest entry (default)")
    regress_mode.add_argument("--resume", dest="regress_mode", action="store_const", const="resume",
                              help="regress: resume unfinished groups on the same staged candidate")
    regress_mode.add_argument("--rerun-failed", dest="regress_mode", action="store_const", const="rerun-failed",
                              help="regress: rerun only failed, flaky, blocked or injection-failed cases")
    parser.add_argument("--background", action="store_true", help="regress: run with a detached local supervisor")
    parser.add_argument("--regression-worker", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--reuse-app", action="store_true",
                        help="stage only: reuse a signed archive if the App build inputs are unchanged")
    parser.add_argument("--app-zip", type=Path, default=None,
                        help="stage only: stage a prebuilt verified signed AlwaysConnect.zip archive")
    parser.add_argument("--report", type=Path)
    parser.add_argument("--chaos-seed", type=int, default=None,
                        help="CHAOS-01: deterministic integer seed for randomized action sequence")
    parser.add_argument("--chaos-steps", type=int, default=None,
                        help="CHAOS-01: replay only the first N steps of the given seed")
    parser.add_argument("--chaos-skip", default=None,
                        help="CHAOS-01: comma-separated 1-based step numbers to skip (e.g. 3,5)")
    parser.add_argument("--chaos-overlap", action="store_true",
                        help="CHAOS-01: issue selected follow-up actions before the prior step finishes converging")
    parser.add_argument("--chaos-overlap-rate", type=float, default=None,
                        help="CHAOS-01: fraction (0, 1] of eligible steps overlapped with the next step (implies --chaos-overlap)")
    parser.add_argument("--soak-cycles", type=int, default=None,
                        help="SOAK-01/SOAK-02: override number of connect/disconnect/switch cycles")
    parser.add_argument("--legacy", choices=("clone-acceptance", *CLONE_CASES))
    args = parser.parse_args()
    if args.chaos_steps is not None and args.chaos_steps < 1:
        parser.error("--chaos-steps must be a positive integer")
    if args.soak_cycles is not None and args.soak_cycles < 1:
        parser.error("--soak-cycles must be a positive integer")
    if args.chaos_overlap_rate is not None and not (0.0 < args.chaos_overlap_rate <= 1.0):
        parser.error("--chaos-overlap-rate must be in (0.0, 1.0]")
    if args.chaos_skip is not None:
        try:
            skip_list = chaos_cases.parse_skip_steps(args.chaos_skip)
        except ValueError as error:
            parser.error(str(error))
        os.environ["ALWAYSCONNECT_CHAOS_SKIP"] = ",".join(str(n) for n in skip_list)
    if args.chaos_seed is not None:
        os.environ["ALWAYSCONNECT_CHAOS_SEED"] = str(args.chaos_seed)
    if args.chaos_steps is not None:
        os.environ["ALWAYSCONNECT_CHAOS_STEPS"] = str(args.chaos_steps)
    if args.chaos_overlap or args.chaos_overlap_rate is not None:
        os.environ["ALWAYSCONNECT_CHAOS_OVERLAP"] = "1"
    if args.chaos_overlap_rate is not None:
        os.environ["ALWAYSCONNECT_CHAOS_OVERLAP_RATE"] = str(args.chaos_overlap_rate)
    if args.soak_cycles is not None:
        os.environ["ALWAYSCONNECT_SOAK_CYCLES"] = str(args.soak_cycles)
    if (args.reuse_app or args.app_zip is not None) and args.action != "stage":
        parser.error("--reuse-app/--app-zip only apply to stage")
    regression_cli.validate(parser, args)
    if args.regression_worker and (args.action != "_batch-worker" or args.case):
        parser.error("Expected a regression batch worker")
    if args.case and args.action != "regress":
        if len(args.case) != 1:
            parser.error("Use regress run to select several guest cases")
        args.case = args.case[0]
        if args.action not in ("batch", "_batch-worker") or (args.action == "batch" and args.groups):
            parser.error("--case selects a single guest case without --groups")
        try:
            batch.diagnostic_group(batch.catalogue(REPO), args.case)
        except RuntimeError as error:
            parser.error(str(error))
        args.slots = 1
    os.umask(0o077)
    if not args.plan_only:
        WORK.mkdir(parents=True, exist_ok=True)
    host = sys.modules[__name__]
    if args.action == "regress":
        try:
            return regression_cli.dispatch(host, args)
        except batch.StoreBusy as error:
            print(error, file=sys.stderr)
            return 4
        except ValueError as error:
            print(error, file=sys.stderr)
            return 2
        except (RuntimeError, subprocess.SubprocessError, OSError) as error:
            print(error, file=sys.stderr)
            return 3
    if args.action == "_batch-worker":
        if args.report is None or args.report.parent != WORK:
            parser.error("A private worker report inside the VM test directory is required")
        interrupted = False

        def interrupt(_signum, _frame):
            nonlocal interrupted
            interrupted = True

        for signum in batch.INTERRUPT_SIGNALS:
            signal.signal(signum, interrupt)
        return batch.worker(host, args.groups, args.slots, args.report, run_group, case_id=args.case,
                            unattended=args.regression_worker, cancelled=lambda: interrupted)
    if args.action == "_legacy-worker":
        dispatch_legacy(args.legacy)
        return 0
    if args.action == "_interrupt-worker":
        batch.require_batch_parent()
        with batch.lock(WORK / "automation.slot-1.lock", wait=True):
            clone_test(lambda _guest, _output: time.sleep(120))
        return 1  # the supervisor should interrupt while the clone is live

    with batch.lock(WORK / "automation.lock"):
        if args.action == "cleanup":
            reclaimed = batch.reclaim_stopped_clones(host)
            print(json.dumps(reclaimed, ensure_ascii=False, indent=2))
            return int(bool(reclaimed["test_clones"]))
        if args.action == "stage":
            with batch.lock(WORK / "automation.slot-1.lock"), batch.lock(WORK / "automation.slot-2.lock"):
                stage_inputs(args.reuse_app, app_zip=args.app_zip)
            return 0
        if args.action == "batch":
            return batch.launch(host, args.groups, args.slots, case_id=args.case)
        # VMs start only inside a batch, on their own userspace network
        # (spec/vm-host-isolation.md 4.1); nothing connects to a VM started elsewhere.
        return batch.launch(host, ["smoke"], 1, legacy=args.action)


if __name__ == "__main__":
    sys.exit(main())
