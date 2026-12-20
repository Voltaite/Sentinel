#!/usr/bin/env python3
"""Sentinel privileged service-control helper (socket-activated, root).

Started by sentinel-control@.service with the accepted socket on stdin/stdout.
It takes no arguments and reads one fixed request line, matched literally. It
never evaluates, concatenates or passes client input to a shell or command.

Protocol:
  guard-upgrade
    Acquire the upgrade/rollback flock non-blocking (state directory and lock
    file opened with openat/O_NOFOLLOW; final directory and lock fd checked by
    fstat). On success reply "ok". Then wait up to 300 seconds for one line:
      release  close the lock fd first, then reply "ok" and exit 0
      EOF      exit 0 (process exit closes the fd and releases the lock)
      timeout  exit non-zero
    The lock is held until release/EOF. "busy" means another process holds it.
  restart-sentinel
    Acquire the same lock (busy -> "busy" and exit 0). On success reply "ok",
    then wait up to 5 seconds for the client's "commit" line. On "commit"
    reply a second "ok" immediately and flush, then detach stdout, wait 2
    seconds, and run the fixed command `systemctl restart sentinel.service`.
    EOF or timeout falls back to proceeding without the second "ok"; wait 2
    seconds and run the fixed command. Outcome is written to stderr (journal)
    as one sanitised line; exit with systemctl's status. The client returns
    HTTP 202 after the second "ok", and the 2s delay keeps that response and
    the accepted audit ahead of the restart.
  reload-suricata
    Acquire the same lock (busy -> "busy" and exit 0), then run the fixed
    command `systemctl reload suricata.service`. Success replies "ok"; failure
    replies one line "error <detail>" (control characters replaced, ~300 chars)
    and exits non-zero.
  ntp-status
    Detect the supported NTP service (chrony or systemd-timesyncd), read its
    status with fixed commands and reply one line `ok {json}` with the fixed
    ten-field object. Operational failures degrade to available fields plus a
    short message; only protocol/input errors reply `error <code>: <detail>`.
  apply-ntp
    Read one more JSON line
    `{"enabled":true|false,"servers":["..."]}` (strict shape, <= 4096 bytes),
    validate it, then acquire the NTP control mutex
    (/var/lib/sentinel/upgrade/.ntp-control.lock; busy -> "busy" and exit 0).
    Write the managed drop-in for the detected NTP service, enable/start it
    (or remove the drop-in and disable it) and reply `ok`. On systemctl
    failure the previous sentinel file is restored, the service
    UnitFileState/ActiveState is restored best-effort (and a reload/restart of
    the old active configuration attempted) before replying
    `error ntp_service_failed: <detail>`.
  ntp-resync
    Acquire the NTP control mutex (busy -> "busy" and exit 0), restart the
    detected active NTP service and reply `ok`. A loaded-but-inactive service
    is not started: reply `error ntp_no_service: no active NTP service found`.
    Other failures reply a single-line `error <code>: <detail>`.
  anything else
    Reply "error unknown request" and exit non-zero.

NTP error codes are fixed: ntp_invalid_request, ntp_no_service,
ntp_dir_missing, ntp_write_failed, ntp_service_failed and
ntp_chrony_include_missing.

Timeouts: the existing guard/restart/reload actions run systemctl without a
timeout; NTP operations bound systemctl show / timedatectl / chronyc at 3s
and NTP systemctl enable/disable/restart/reload-or-restart/start/stop/... at
15s.

The helper is a separate systemd unit and is not part of sentinel.service's
cgroup, so restarting sentinel.service does not kill the helper.

Test-only environment variables SENTINEL_CONTROL_UPGRADE_LOCK,
SENTINEL_CONTROL_NTP_LOCK, SENTINEL_CONTROL_TEST_PATH and
SENTINEL_CONTROL_NTP_ETC are honored only when SENTINEL_CONTROL_TESTING=1;
the production unit does not set them, so the live helper always uses the
fixed lock paths, fixed /etc NTP root and fixed program search PATH.
"""

import datetime
import errno
import fcntl
import ipaddress
import json
import math
import os
import re
import select
import stat
import subprocess
import sys
import time

DEFAULT_LOCK_PATH = "/var/lib/sentinel/upgrade/.upgrade-rollback.lock"
DEFAULT_NTP_LOCK_PATH = "/var/lib/sentinel/upgrade/.ntp-control.lock"
DEFAULT_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
TESTING_ENV = "SENTINEL_CONTROL_TESTING"
NTP_ETC_ENV = "SENTINEL_CONTROL_NTP_ETC"
NTP_LOCK_ENV = "SENTINEL_CONTROL_NTP_LOCK"
DEFAULT_NTP_ETC_ROOT = "/etc"
SYSTEMCTL_SHOW_TIMEOUT = 3.0
STATUS_PROGRAM_TIMEOUT = 3.0
SYSTEMCTL_NTP_TIMEOUT = 15.0
FIRST_LINE_TIMEOUT = 5.0
APPLY_LINE_TIMEOUT = 5.0
GUARD_RELEASE_TIMEOUT = 300.0
RESTART_COMMIT_TIMEOUT = 5.0
RESTART_DELAY = 2.0
MAX_LINE_BYTES = 4096
ERROR_LIMIT = 300
NTP_STATUS_LIMIT = 4096
NTP_MAX_SERVERS = 8
NTP_STATUS_FIELD_LIMIT = 120
NTP_SERVER_RE = re.compile(r"^[A-Za-z0-9.:-]{1,253}$")


class ControlError(Exception):
    """An operational/protocol error that can be reported to the client."""


class NtpError(Exception):
    """A fixed-code NTP request failure with a sanitised detail string."""

    def __init__(self, code, detail):
        super().__init__(detail)
        self.code = code
        self.detail = detail


class LockBusy(Exception):
    """Another upgrade/rollback/control action holds the lock."""


class InputTimeout(Exception):
    """No complete line arrived before the deadline."""


class LineTooLong(Exception):
    """The client sent an overlong request line."""


def one_line(value, limit=ERROR_LIMIT):
    """Replace non-printable characters with spaces and bound the length."""
    text = "" if value is None else str(value)
    cleaned = "".join(ch if ch.isprintable() else " " for ch in text)
    cleaned = cleaned.strip()
    if len(cleaned) > limit:
        cleaned = cleaned[:limit]
    return cleaned


def send_reply(text):
    sys.stdout.write(text + "\n")
    sys.stdout.flush()


def detach_stdout():
    """Point fd 1 at /dev/null so later library output cannot hit SIGPIPE."""
    try:
        sys.stdout.flush()
    except OSError:
        pass
    try:
        devnull_fd = os.open(os.devnull, os.O_WRONLY)
    except OSError:
        return
    try:
        if devnull_fd != 1:
            os.dup2(devnull_fd, 1)
    finally:
        if devnull_fd != 1:
            os.close(devnull_fd)


def log_journal(message):
    sys.stderr.write(one_line(message) + "\n")
    sys.stderr.flush()


def close_fd(fd):
    if fd is not None:
        try:
            os.close(fd)
        except OSError:
            pass


class LineReader:
    """Read newline-terminated lines from a raw fd with a total deadline."""

    def __init__(self, fd=0, max_bytes=MAX_LINE_BYTES):
        self.fd = fd
        self.max_bytes = max_bytes
        self.buf = b""

    def readline(self, timeout):
        deadline = time.monotonic() + timeout
        while True:
            newline = self.buf.find(b"\n")
            if newline != -1:
                line = self.buf[:newline]
                self.buf = self.buf[newline + 1 :]
                if len(line) > self.max_bytes:
                    raise LineTooLong()
                return line.decode("utf-8", "replace")
            if len(self.buf) > self.max_bytes:
                raise LineTooLong()
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise InputTimeout()
            try:
                ready, _, _ = select.select([self.fd], [], [], remaining)
            except InterruptedError:
                continue
            if not ready:
                raise InputTimeout()
            try:
                chunk = os.read(self.fd, 4096)
            except InterruptedError:
                continue
            except OSError as exc:
                raise ControlError("cannot read request: " + (exc.strerror or str(exc)))
            if not chunk:
                if self.buf:
                    line = self.buf
                    self.buf = b""
                    if len(line) > self.max_bytes:
                        raise LineTooLong()
                    return line.decode("utf-8", "replace")
                return None
            self.buf += chunk

    def has_extra_line(self):
        """Return True when bytes beyond the lines already read are pending."""
        if self.buf:
            return True
        try:
            ready, _, _ = select.select([self.fd], [], [], 0)
        except (OSError, ValueError):
            return False
        if not ready:
            return False
        try:
            chunk = os.read(self.fd, 4096)
        except InterruptedError:
            return False
        except OSError:
            return True
        if not chunk:
            return False
        return True


def testing_enabled():
    return os.environ.get(TESTING_ENV) == "1"


def resolve_lock_path_for(env_name, default_path, label):
    if testing_enabled():
        raw = os.environ.get(env_name) or default_path
    else:
        raw = default_path
    if not os.path.isabs(raw) or raw.endswith("/"):
        raise ControlError(label + " lock path is not an absolute file path")
    parts = [part for part in raw.split("/") if part != ""]
    if not parts or any(part in (".", "..") for part in parts):
        raise ControlError(label + " lock path contains a forbidden component")
    directory = "/" + "/".join(parts[:-1])
    name = parts[-1]
    if name in ("", ".", ".."):
        raise ControlError("invalid " + label.lower() + " lock file name")
    return directory, name


def resolve_lock_path():
    return resolve_lock_path_for(
        "SENTINEL_CONTROL_UPGRADE_LOCK", DEFAULT_LOCK_PATH, "upgrade"
    )


def resolve_ntp_lock_path():
    return resolve_lock_path_for(NTP_LOCK_ENV, DEFAULT_NTP_LOCK_PATH, "NTP")


def map_directory_error(exc, label="upgrade"):
    if exc.errno == errno.ELOOP:
        return ControlError(label + " state directory must not contain symlink components")
    if exc.errno == errno.ENOTDIR:
        return ControlError(label + " state directory path is not a directory")
    if exc.errno == errno.EACCES:
        return ControlError("permission denied opening " + label + " state directory")
    return ControlError(
        "cannot open " + label + " state directory: " + (exc.strerror or str(exc))
    )


def open_state_dir(directory, label="upgrade"):
    """Open directory via openat walk from /, rejecting symlink components.

    The final state directory is created with mkdir(..., dir_fd, 0o700) when
    missing, and checked with fstat on the opened fd: directory, owned by the
    current euid (root for the live helper), and no group/other write bits.
    No path-based chmod is performed.
    """
    if not os.path.isabs(directory):
        raise ControlError(label + " state directory is not absolute")
    components = []
    for part in directory.split("/"):
        if part == "":
            continue
        if part in (".", ".."):
            raise ControlError(label + " state directory contains a forbidden component")
        components.append(part)
    open_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
    try:
        current = os.open("/", open_flags)
    except OSError as exc:
        raise ControlError("cannot open root directory: " + (exc.strerror or str(exc)))
    try:
        for index, component in enumerate(components):
            last = index == len(components) - 1
            component_flags = open_flags | os.O_NOFOLLOW
            try:
                next_fd = os.open(component, component_flags, dir_fd=current)
            except FileNotFoundError:
                if not last:
                    raise ControlError(label + " state directory parent is missing")
                try:
                    os.mkdir(component, 0o700, dir_fd=current)
                except FileExistsError:
                    pass
                except OSError as exc:
                    raise ControlError(
                        "cannot create " + label + " state directory: "
                        + (exc.strerror or str(exc))
                    )
                try:
                    next_fd = os.open(component, component_flags, dir_fd=current)
                except OSError as exc:
                    raise map_directory_error(exc, label)
            except OSError as exc:
                raise map_directory_error(exc, label)
            os.close(current)
            current = next_fd

        info = os.fstat(current)
        if not stat.S_ISDIR(info.st_mode):
            raise ControlError(label + " state directory is not a directory")
        if info.st_uid != os.geteuid():
            raise ControlError(label + " state directory is not owned by the current user")
        if info.st_mode & 0o022:
            raise ControlError(label + " state directory allows group/other writes")
        return current
    except BaseException:
        close_fd(current)
        raise


def acquire_lock_with(resolver, label):
    """Acquire the non-blocking exclusive lock, returning its fd.

    Raises LockBusy when held elsewhere, ControlError for unsafe/IO errors.
    """
    directory, lock_name = resolver()
    dir_fd = open_state_dir(directory, label)
    try:
        flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
        try:
            lock_fd = os.open(lock_name, flags, 0o600, dir_fd=dir_fd)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                raise ControlError(
                    label + " lock file must not be a symlink or non-regular file"
                )
            if exc.errno == errno.EACCES:
                raise ControlError("permission denied opening " + label + " lock file")
            raise ControlError(
                "cannot open " + label + " lock file: " + (exc.strerror or str(exc))
            )
    finally:
        close_fd(dir_fd)

    try:
        info = os.fstat(lock_fd)
        if not stat.S_ISREG(info.st_mode):
            raise ControlError(label + " lock file is not a regular file")
        if info.st_uid != os.geteuid():
            raise ControlError(label + " lock file is not owned by the current user")
        if stat.S_IMODE(info.st_mode) != 0o600:
            try:
                os.fchmod(lock_fd, 0o600)
            except OSError as exc:
                raise ControlError(
                    "cannot restrict " + label + " lock file permissions: "
                    + (exc.strerror or str(exc))
                )
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise LockBusy()
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EAGAIN):
                raise LockBusy()
            raise ControlError(
                "cannot lock " + label + " lock file: " + (exc.strerror or str(exc))
            )
        return lock_fd
    except BaseException:
        close_fd(lock_fd)
        raise


def acquire_lock():
    return acquire_lock_with(resolve_lock_path, "upgrade")


def acquire_ntp_control_lock():
    return acquire_lock_with(resolve_ntp_lock_path, "NTP")


def find_program(name, default_path=DEFAULT_PATH):
    """Resolve a fixed program from PATH plus a gated test-only prefix."""
    test_path = os.environ.get("SENTINEL_CONTROL_TEST_PATH", "") if testing_enabled() else ""
    search_path = (test_path + ":" if test_path else "") + default_path
    for directory in search_path.split(":"):
        if not directory:
            continue
        candidate = os.path.join(directory, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def find_systemctl():
    """Resolve systemctl from a fixed PATH (plus a gated test-only prefix)."""
    return find_program("systemctl")


def run_program(name, args, default_path=DEFAULT_PATH, timeout=None):
    """Run a fixed program; timeout is seconds or None for no timeout."""
    executable = find_program(name, default_path)
    if executable is None:
        return 127, name + " not found in fixed PATH"
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    try:
        completed = subprocess.run(
            [executable] + list(args),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            env=env,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return 124, "{} timed out".format(name)
    except OSError as exc:
        return 126, "cannot execute {}: {}".format(name, exc.strerror or str(exc))
    output = (completed.stdout or b"") + (completed.stderr or b"")
    return completed.returncode, output.decode("utf-8", "replace")


def run_systemctl(args, timeout=None):
    return run_program("systemctl", args, timeout=timeout)


# --- NTP management --------------------------------------------------------


def send_ntp_error(code, detail):
    prefix = "error {}: ".format(code)
    budget = max(0, ERROR_LIMIT - len(prefix))
    cleaned = one_line(detail, limit=budget)
    if not cleaned:
        cleaned = "request failed"
    send_reply(prefix + cleaned)


def resolve_ntp_etc_root():
    """Return (display path, components) for the NTP configuration root."""
    if testing_enabled():
        raw = os.environ.get(NTP_ETC_ENV) or DEFAULT_NTP_ETC_ROOT
    else:
        raw = DEFAULT_NTP_ETC_ROOT
    if not os.path.isabs(raw) or raw.endswith("/") or "\x00" in raw:
        raise NtpError("ntp_invalid_request", "invalid NTP configuration root")
    parts = [part for part in raw.split("/") if part != ""]
    if not parts or any(part in (".", "..") for part in parts):
        raise NtpError("ntp_invalid_request", "invalid NTP configuration root")
    return "/" + "/".join(parts), parts


def open_ntp_dir(root_parts, subdirs, label):
    """Open root_parts + subdirs with an O_NOFOLLOW openat walk.

    Components of the redirected test root above the root's final component
    are only checked for symlinks/non-directories; the final root component
    and every directory below it must be owned by the current euid and must
    not be group/other writable. Missing directories are never created.
    """
    components = list(root_parts) + list(subdirs)
    enforce_from = len(root_parts) - 1
    open_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC
    try:
        current = os.open("/", open_flags)
    except OSError as exc:
        raise NtpError(
            "ntp_dir_missing",
            "cannot open root directory: " + (exc.strerror or str(exc)),
        )
    try:
        for index, component in enumerate(components):
            try:
                next_fd = os.open(component, open_flags | os.O_NOFOLLOW, dir_fd=current)
            except FileNotFoundError:
                raise NtpError(
                    "ntp_dir_missing", "NTP configuration directory is missing: " + label
                )
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise NtpError(
                        "ntp_write_failed",
                        "NTP configuration directory must not contain symlinks: " + label,
                    )
                if exc.errno == errno.ENOTDIR:
                    raise NtpError(
                        "ntp_write_failed",
                        "NTP configuration directory path is not a directory: " + label,
                    )
                if exc.errno == errno.EACCES:
                    raise NtpError(
                        "ntp_write_failed",
                        "permission denied opening NTP configuration directory: " + label,
                    )
                raise NtpError(
                    "ntp_write_failed",
                    "cannot open NTP configuration directory: {} ({})".format(
                        label, exc.strerror or str(exc)
                    ),
                )
            os.close(current)
            current = next_fd
            if index >= enforce_from:
                info = os.fstat(current)
                if not stat.S_ISDIR(info.st_mode):
                    raise NtpError(
                        "ntp_write_failed",
                        "NTP configuration path is not a directory: " + label,
                    )
                if info.st_uid != os.geteuid():
                    raise NtpError(
                        "ntp_write_failed",
                        "NTP configuration directory has an unexpected owner: " + label,
                    )
                if info.st_mode & 0o022:
                    raise NtpError(
                        "ntp_write_failed",
                        "NTP configuration directory allows group/other writes: " + label,
                    )
        return current
    except NtpError:
        close_fd(current)
        raise
    except OSError as exc:
        close_fd(current)
        raise NtpError(
            "ntp_write_failed",
            "NTP configuration directory operation failed: {} ({})".format(
                label, exc.strerror or str(exc)
            ),
        )
    except BaseException:
        close_fd(current)
        raise


def stat_at(dir_fd, name, display=None):
    try:
        return os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return None
    except OSError as exc:
        target = display if display is not None else name
        raise NtpError(
            "ntp_write_failed",
            "cannot inspect NTP configuration file: {} ({})".format(
                target, exc.strerror or str(exc)
            ),
        )


def read_regular_at(dir_fd, name, display):
    """Read an existing regular file through dir_fd without following links."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        fd = os.open(name, flags, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
            raise NtpError(
                "ntp_write_failed",
                "NTP configuration file must be a regular file: " + display,
            )
        raise NtpError(
            "ntp_write_failed",
            "cannot read NTP configuration file: {} ({})".format(
                display, exc.strerror or str(exc)
            ),
        )
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise NtpError(
                "ntp_write_failed",
                "NTP configuration file must be a regular file: " + display,
            )
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > (1 << 20):
                raise NtpError(
                    "ntp_write_failed",
                    "NTP configuration file is too large: " + display,
                )
        return b"".join(chunks)
    except OSError as exc:
        raise NtpError(
            "ntp_write_failed",
            "cannot read NTP configuration file: {} ({})".format(
                display, exc.strerror or str(exc)
            ),
        )
    finally:
        close_fd(fd)


def snapshot_existing(dir_fd, name, display):
    """Return (exists, bytes) after validating an existing target file."""
    st = stat_at(dir_fd, name, display)
    if st is None:
        return False, None
    if not stat.S_ISREG(st.st_mode):
        raise NtpError(
            "ntp_write_failed",
            "NTP configuration file must be a regular file: " + display,
        )
    if st.st_uid != os.geteuid():
        raise NtpError(
            "ntp_write_failed",
            "NTP configuration file has an unexpected owner: " + display,
        )
    data = read_regular_at(dir_fd, name, display)
    if data is None:
        return False, None
    return True, data


def write_ntp_file(dir_fd, name, content, display):
    """Atomically replace a root-owned regular sentinel drop-in via openat."""
    existing = stat_at(dir_fd, name, display)
    if existing is not None:
        if not stat.S_ISREG(existing.st_mode):
            raise NtpError(
                "ntp_write_failed",
                "NTP configuration file must be a regular file: " + display,
            )
        if existing.st_uid != os.geteuid():
            raise NtpError(
                "ntp_write_failed",
                "NTP configuration file has an unexpected owner: " + display,
            )
    data = content if isinstance(content, bytes) else content.encode("utf-8")
    tmp_name = ".{}.tmp.{}.{}".format(name, os.getpid(), os.urandom(6).hex())
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = None
    try:
        fd = os.open(tmp_name, flags, 0o644, dir_fd=dir_fd)
        os.fchmod(fd, 0o644)
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError(errno.EIO, "short write")
            view = view[written:]
        os.fsync(fd)
        os.close(fd)
        fd = None
        again = stat_at(dir_fd, name, display)
        if again is not None:
            if not stat.S_ISREG(again.st_mode) or again.st_uid != os.geteuid():
                raise NtpError(
                    "ntp_write_failed",
                    "NTP configuration file must be a regular file: " + display,
                )
        os.rename(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        tmp_name = None
        try:
            os.fsync(dir_fd)
        except OSError:
            pass
    except NtpError:
        raise
    except OSError as exc:
        raise NtpError(
            "ntp_write_failed",
            "cannot write NTP configuration file: {} ({})".format(
                display, exc.strerror or str(exc)
            ),
        )
    finally:
        close_fd(fd)
        if tmp_name is not None:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass


def remove_ntp_file(dir_fd, name, display):
    """Remove an existing regular sentinel drop-in; return (existed, bytes)."""
    existing = stat_at(dir_fd, name, display)
    if existing is None:
        return False, None
    if not stat.S_ISREG(existing.st_mode):
        raise NtpError(
            "ntp_write_failed",
            "NTP configuration file must be a regular file: " + display,
        )
    if existing.st_uid != os.geteuid():
        raise NtpError(
            "ntp_write_failed",
            "NTP configuration file has an unexpected owner: " + display,
        )
    old = read_regular_at(dir_fd, name, display)
    try:
        os.unlink(name, dir_fd=dir_fd)
    except OSError as exc:
        raise NtpError(
            "ntp_write_failed",
            "cannot remove NTP configuration file: {} ({})".format(
                display, exc.strerror or str(exc)
            ),
        )
    return True, old


def sentinel_file_managed(root_parts, subdirs, filename, label):
    try:
        dir_fd = open_ntp_dir(root_parts, subdirs, label)
    except NtpError:
        return False
    try:
        st = stat_at(dir_fd, filename, label + "/" + filename)
        return st is not None and stat.S_ISREG(st.st_mode)
    except NtpError:
        return False
    finally:
        close_fd(dir_fd)


def is_valid_ntp_server(value):
    if not isinstance(value, str):
        return False
    if not (1 <= len(value) <= 253):
        return False
    if not NTP_SERVER_RE.fullmatch(value):
        return False
    if value[0] in "-.":
        return False
    if ":" in value:
        if "%" in value:
            return False
        try:
            ipaddress.IPv6Address(value)
        except ValueError:
            return False
        return True
    if all(ch in "0123456789." for ch in value):
        try:
            ipaddress.IPv4Address(value)
        except ValueError:
            return False
        return True
    if value.endswith("."):
        return False
    labels = value.split(".")
    if any(label == "" for label in labels):
        return False
    for label in labels:
        if not (1 <= len(label) <= 63):
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
        if not all(ch.isalnum() or ch == "-" for ch in label):
            return False
    return True


def validate_ntp_settings(line):
    def reject_constant(_value):
        raise ValueError("constant not allowed")

    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result

    try:
        obj = json.loads(
            line,
            object_pairs_hook=unique_object,
            parse_constant=reject_constant,
        )
    except Exception:
        raise NtpError("ntp_invalid_request", "invalid NTP request")
    if not isinstance(obj, dict):
        raise NtpError("ntp_invalid_request", "invalid NTP request")
    if set(obj.keys()) != {"enabled", "servers"}:
        raise NtpError("ntp_invalid_request", "invalid NTP request")
    enabled = obj["enabled"]
    if type(enabled) is not bool:
        raise NtpError("ntp_invalid_request", "invalid NTP request")
    servers = obj["servers"]
    if not isinstance(servers, list):
        raise NtpError("ntp_invalid_request", "invalid NTP server list")
    if len(servers) > NTP_MAX_SERVERS:
        raise NtpError("ntp_invalid_request", "invalid NTP server list")
    seen = set()
    for server in servers:
        if type(server) is not str or not is_valid_ntp_server(server):
            raise NtpError("ntp_invalid_request", "invalid NTP server list")
        lowered = server.lower()
        if lowered in seen:
            raise NtpError("ntp_invalid_request", "invalid NTP server list")
        seen.add(lowered)
    if enabled and not servers:
        raise NtpError("ntp_invalid_request", "invalid NTP server list")
    return enabled, list(servers)


def parse_show_output(text):
    values = {}
    for line in text.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip()
    return values


def read_unit_state(unit):
    rc, output = run_systemctl(
        ("show", "-p", "LoadState", "-p", "UnitFileState", "-p", "ActiveState",
         unit),
        timeout=SYSTEMCTL_SHOW_TIMEOUT,
    )
    if rc != 0:
        return {}
    return parse_show_output(output)


def detect_ntp_service_details():
    """Return (service_name or None, active_bool, selected Unit state)."""
    timesyncd = read_unit_state("systemd-timesyncd.service")
    chrony = read_unit_state("chrony.service")

    if chrony.get("ActiveState") == "active":
        return "chrony", True, chrony
    if timesyncd.get("ActiveState") == "active":
        return "systemd-timesyncd", True, timesyncd
    if chrony.get("LoadState") == "loaded":
        return "chrony", False, chrony
    if timesyncd.get("LoadState") == "loaded":
        return "systemd-timesyncd", False, timesyncd
    return None, False, {}


def detect_ntp_service():
    """Return (service_name or None, active_bool) using systemctl show."""
    service, active, _state = detect_ntp_service_details()
    return service, active


def ntp_unit_name(service):
    if service == "chrony":
        return "chrony.service"
    return "systemd-timesyncd.service"


def ntp_reload_args(service):
    if service == "chrony":
        return ("reload-or-restart", "chrony.service")
    return ("restart", "systemd-timesyncd.service")


def systemctl_failure_detail(rc, output):
    cleaned = one_line(output, limit=ERROR_LIMIT)
    if cleaned:
        return cleaned
    return "systemctl failed (rc={})".format(rc)


def check_chrony_include(root_parts):
    chrony_fd = open_ntp_dir(root_parts, ["chrony"], "/etc/chrony")
    try:
        st = stat_at(chrony_fd, "chrony.conf", "/etc/chrony/chrony.conf")
        if st is None:
            raise NtpError(
                "ntp_chrony_include_missing",
                "chrony.conf does not include /etc/chrony/sources.d",
            )
        if not stat.S_ISREG(st.st_mode):
            raise NtpError(
                "ntp_write_failed", "chrony.conf must be a regular file"
            )
        try:
            fd = os.open(
                "chrony.conf",
                os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                dir_fd=chrony_fd,
            )
        except FileNotFoundError:
            raise NtpError(
                "ntp_chrony_include_missing",
                "chrony.conf does not include /etc/chrony/sources.d",
            )
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise NtpError(
                    "ntp_write_failed", "chrony.conf must not be a symlink"
                )
            raise NtpError(
                "ntp_chrony_include_missing",
                "chrony.conf does not include /etc/chrony/sources.d",
            )
        try:
            try:
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode):
                    raise NtpError(
                        "ntp_write_failed", "chrony.conf must be a regular file"
                    )
                chunks = []
                total = 0
                while True:
                    chunk = os.read(fd, 65536)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                    if total > (1 << 20):
                        raise NtpError(
                            "ntp_chrony_include_missing",
                            "chrony.conf does not include /etc/chrony/sources.d",
                        )
                data = b"".join(chunks)
            except OSError as exc:
                raise NtpError(
                    "ntp_write_failed",
                    "cannot read chrony.conf: " + (exc.strerror or str(exc)),
                )
        finally:
            close_fd(fd)
    finally:
        close_fd(chrony_fd)

    text = data.decode("utf-8", "replace")
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        tokens = []
        for token in stripped.split():
            if token.startswith("#"):
                break
            tokens.append(token)
        if (
            len(tokens) == 2
            and tokens[0] == "sourcedir"
            and tokens[1] == "/etc/chrony/sources.d"
        ):
            return
    raise NtpError(
        "ntp_chrony_include_missing",
        "chrony.conf does not include /etc/chrony/sources.d",
    )


def build_timesyncd_content(servers):
    return (
        "# Managed by Sentinel (sentinel-control). Do not edit; changes are overwritten.\n"
        "[Time]\n"
        "NTP=" + " ".join(servers) + "\n"
    )


def build_chrony_content(servers):
    lines = [
        "# Managed by Sentinel (sentinel-control). Do not edit; changes are overwritten.\n"
    ]
    for server in servers:
        lines.append("server {} iburst\n".format(server))
    return "".join(lines)


def restore_service_state(service, before_state):
    """Best-effort restore of earlier UnitFileState/ActiveState after a failure."""
    unit = ntp_unit_name(service)
    after = read_unit_state(unit)
    if not after:
        return
    prev_uf = before_state.get("UnitFileState")
    cur_uf = after.get("UnitFileState")
    prev_active = before_state.get("ActiveState")
    cur_active = after.get("ActiveState")
    prev_is_active = prev_active == "active"
    cur_is_active = cur_active == "active"
    commands = []
    if prev_is_active and not cur_is_active:
        commands.append(("start", unit))
    elif not prev_is_active and cur_is_active:
        commands.append(("stop", unit))
    if prev_uf == "disabled" and cur_uf not in (None, "", "disabled"):
        commands.append(("disable", unit))
    elif prev_uf == "enabled" and cur_uf not in (None, "", "enabled"):
        commands.append(("enable", unit))
    for command in commands:
        rc, output = run_systemctl(command, timeout=SYSTEMCTL_NTP_TIMEOUT)
        if rc != 0:
            log_journal(
                "apply-ntp: failed to restore NTP service state ({}): {}".format(
                    " ".join(command), one_line(output)
                )
            )


def rollback_ntp_configuration(
    service, dir_fd, filename, display, old_exists, old_bytes, before_state
):
    try:
        if old_exists:
            write_ntp_file(dir_fd, filename, old_bytes, display)
        else:
            try:
                remove_ntp_file(dir_fd, filename, display)
            except NtpError:
                pass
    except (NtpError, OSError) as exc:
        log_journal(
            "apply-ntp: failed to restore previous NTP configuration: "
            + one_line(str(exc))
        )
    restore_service_state(service, before_state)
    if before_state.get("ActiveState") == "active":
        rc, output = run_systemctl(
            ntp_reload_args(service), timeout=SYSTEMCTL_NTP_TIMEOUT
        )
        if rc != 0:
            log_journal(
                "apply-ntp: failed to reload previous NTP configuration: "
                + one_line(output)
            )


def command_apply_ntp(reader):
    lock_fd = None

    def release_lock():
        nonlocal lock_fd
        if lock_fd is not None:
            close_fd(lock_fd)
            lock_fd = None

    try:
        try:
            line = reader.readline(APPLY_LINE_TIMEOUT)
        except InputTimeout:
            raise NtpError("ntp_invalid_request", "NTP settings timeout")
        except LineTooLong:
            raise NtpError("ntp_invalid_request", "NTP settings line too long")
        except ControlError as exc:
            raise NtpError("ntp_invalid_request", one_line(exc, 120))
        if line is None:
            raise NtpError("ntp_invalid_request", "missing NTP settings")
        if reader.has_extra_line():
            raise NtpError("ntp_invalid_request", "unexpected extra input")

        enabled, servers = validate_ntp_settings(line)
        try:
            lock_fd = acquire_ntp_control_lock()
        except LockBusy:
            send_reply("busy")
            return 0
        except ControlError as exc:
            raise NtpError(
                "ntp_write_failed",
                "cannot acquire NTP control lock: " + one_line(exc, 160),
            )

        _root_display, root_parts = resolve_ntp_etc_root()
        service, _active, before_state = detect_ntp_service_details()
        if service is None:
            raise NtpError("ntp_no_service", "no supported NTP service found")

        if service == "systemd-timesyncd":
            subdirs = ["systemd", "timesyncd.conf.d"]
            filename = "sentinel.conf"
            display = "/etc/systemd/timesyncd.conf.d/sentinel.conf"
            label = "/etc/systemd/timesyncd.conf.d"
            content = build_timesyncd_content(servers)
        else:
            check_chrony_include(root_parts)
            subdirs = ["chrony", "sources.d"]
            filename = "sentinel.sources"
            display = "/etc/chrony/sources.d/sentinel.sources"
            label = "/etc/chrony/sources.d"
            content = build_chrony_content(servers)

        dir_fd = open_ntp_dir(root_parts, subdirs, label)
        try:
            if enabled:
                old_exists, old_bytes = snapshot_existing(dir_fd, filename, display)
                write_ntp_file(dir_fd, filename, content, display)
                steps = (
                    ("enable", ("enable", "--now", ntp_unit_name(service))),
                    ("reload", ntp_reload_args(service)),
                )
            else:
                old_exists, old_bytes = remove_ntp_file(dir_fd, filename, display)
                steps = (
                    ("disable", ("disable", "--now", ntp_unit_name(service))),
                )

            failed_rc = None
            failed_output = ""
            for _label, args in steps:
                rc, output = run_systemctl(args, timeout=SYSTEMCTL_NTP_TIMEOUT)
                if rc != 0:
                    failed_rc = rc
                    failed_output = output
                    break
            if failed_rc is not None:
                rollback_ntp_configuration(
                    service,
                    dir_fd,
                    filename,
                    display,
                    old_exists,
                    old_bytes,
                    before_state,
                )
                raise NtpError(
                    "ntp_service_failed",
                    systemctl_failure_detail(failed_rc, failed_output),
                )
        finally:
            close_fd(dir_fd)
        release_lock()
        send_reply("ok")
        return 0
    except NtpError as exc:
        release_lock()
        send_ntp_error(exc.code, exc.detail)
        return 1
    except OSError as exc:
        release_lock()
        send_ntp_error(
            "ntp_write_failed",
            "NTP operation failed: " + one_line(exc.strerror or str(exc)),
        )
        return 1
    except ControlError as exc:
        release_lock()
        send_ntp_error("ntp_write_failed", one_line(str(exc), 160))
        return 1
    finally:
        release_lock()


def command_ntp_resync():
    lock_fd = None

    def release_lock():
        nonlocal lock_fd
        if lock_fd is not None:
            close_fd(lock_fd)
            lock_fd = None

    try:
        try:
            lock_fd = acquire_ntp_control_lock()
        except LockBusy:
            send_reply("busy")
            return 0
        except ControlError as exc:
            raise NtpError(
                "ntp_write_failed",
                "cannot acquire NTP control lock: " + one_line(exc, 160),
            )
        service, active = detect_ntp_service()
        if service is None:
            raise NtpError("ntp_no_service", "no supported NTP service found")
        if not active:
            raise NtpError("ntp_no_service", "no active NTP service found")
        args = ("restart", ntp_unit_name(service))
        rc, output = run_systemctl(args, timeout=SYSTEMCTL_NTP_TIMEOUT)
        if rc != 0:
            raise NtpError(
                "ntp_service_failed", systemctl_failure_detail(rc, output)
            )
        release_lock()
        send_reply("ok")
        return 0
    except NtpError as exc:
        release_lock()
        send_ntp_error(exc.code, exc.detail)
        return 1
    except OSError as exc:
        release_lock()
        send_ntp_error(
            "ntp_service_failed",
            "NTP resync failed: " + one_line(exc.strerror or str(exc)),
        )
        return 1
    finally:
        release_lock()


def parse_timesync_status_offset(value):
    match = re.match(
        r"^([+-]?[0-9]+(?:\.[0-9]+)?)\s*(ms|us|ns|s)\b", value.strip()
    )
    if not match:
        return None
    try:
        number = float(match.group(1))
    except ValueError:
        return None
    unit = match.group(2)
    if unit == "ms":
        result = number
    elif unit == "us":
        result = number / 1000.0
    elif unit == "ns":
        result = number / 1000000.0
    else:
        result = number * 1000.0
    if not math.isfinite(result):
        return None
    return round(result, 6)


def parse_timesync_receive_time(value):
    text = value.strip()
    try:
        stamp = datetime.datetime.strptime(text, "%a %Y-%m-%d %H:%M:%S UTC")
    except ValueError:
        return None
    return stamp.strftime("%Y-%m-%dT%H:%M:%SZ")


def collect_timesyncd_state(root_parts, active):
    messages = []
    synchronized = None
    server = None
    server_address = None
    offset_ms = None
    last_sync = None

    rc, output = run_program(
        "timedatectl",
        ("show", "-p", "NTPSynchronized"),
        timeout=STATUS_PROGRAM_TIMEOUT,
    )
    if rc == 0:
        values = parse_show_output(output)
        raw_sync = values.get("NTPSynchronized")
        if raw_sync is not None:
            lowered = raw_sync.strip().lower()
            if lowered in ("yes", "true", "1"):
                synchronized = True
            elif lowered in ("no", "false", "0"):
                synchronized = False
            else:
                messages.append("timedatectl returned an unrecognised sync state")
        else:
            messages.append("timedatectl did not report NTPSynchronized")
    else:
        messages.append(
            "timedatectl show failed (rc={}): {}".format(
                rc, systemctl_failure_detail(rc, output)
            )
        )

    rc, output = run_program(
        "timedatectl",
        ("timesync-status", "--no-pager"),
        timeout=STATUS_PROGRAM_TIMEOUT,
    )
    if rc == 0:
        for line in output.splitlines():
            stripped = line.strip()
            if stripped.startswith("Server:"):
                value = stripped[len("Server:"):].strip()
                match = re.match(r"^(\S+)(?:\s+\(([^)]*)\))?$", value)
                if match:
                    address_part = match.group(1)
                    name_part = match.group(2)
                    if address_part:
                        server_address = address_part
                    if name_part and name_part.strip():
                        server = name_part.strip()
                elif value:
                    server = value
            elif stripped.startswith("Offset:"):
                value = stripped[len("Offset:"):].strip()
                parsed = parse_timesync_status_offset(value)
                if parsed is not None:
                    offset_ms = parsed
    else:
        messages.append(
            "timedatectl timesync-status failed (rc={}): {}".format(
                rc, systemctl_failure_detail(rc, output)
            )
        )

    rc, output = run_program(
        "timedatectl",
        ("show-timesync", "--all"),
        timeout=STATUS_PROGRAM_TIMEOUT,
    )
    if rc == 0:
        values = {}
        for line in output.splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip()
        server_name = values.get("ServerName")
        if server_name:
            server = server_name
        server_addr = values.get("ServerAddress")
        if server_addr:
            server_address = server_addr
        ntp_message = values.get("NTPMessage", "")
        match = re.search(r"ReceiveTimestamp=([^,}]+)", ntp_message)
        if not match:
            match = re.search(r"ReceiveTimestamp=([^,}\n]+)", output)
        if match:
            last_sync = parse_timesync_receive_time(match.group(1))
    else:
        messages.append(
            "timedatectl show-timesync failed (rc={}): {}".format(
                rc, systemctl_failure_detail(rc, output)
            )
        )

    managed = sentinel_file_managed(
        root_parts,
        ["systemd", "timesyncd.conf.d"],
        "sentinel.conf",
        "/etc/systemd/timesyncd.conf.d",
    )
    return {
        "service": "systemd-timesyncd",
        "available": True,
        "active": bool(active),
        "synchronized": synchronized,
        "server": server,
        "server_address": server_address,
        "offset_ms": offset_ms,
        "last_sync": last_sync,
        "managed": managed,
        "message": "; ".join(messages) if messages else None,
    }


def parse_chrony_ref_time(value):
    normalized = " ".join(value.split())
    try:
        stamp = datetime.datetime.strptime(
            normalized, "%a %b %d %H:%M:%S %Y"
        )
    except ValueError:
        return None
    return stamp.strftime("%Y-%m-%dT%H:%M:%SZ")


def collect_chrony_state(root_parts, active):
    messages = []
    synchronized = None
    server = None
    server_address = None
    offset_ms = None
    last_sync = None

    rc, output = run_program(
        "chronyc", ("tracking",), timeout=STATUS_PROGRAM_TIMEOUT
    )
    if rc != 0:
        messages.append(
            "chronyc tracking failed (rc={}): {}".format(
                rc, systemctl_failure_detail(rc, output)
            )
        )
    else:
        system_offset = None
        last_offset = None
        leap_found = False
        for line in output.splitlines():
            match = re.match(
                r"^\s*Reference ID\s*:\s*(\S+)(?:\s+\(([^)]*)\))?", line
            )
            if match:
                ref_id = match.group(1)
                ref_name = (match.group(2) or "").strip()
                if ref_id:
                    server_address = ref_id
                if ref_name:
                    server = ref_name
                continue
            match = re.match(r"^\s*Ref time \(UTC\)\s*:\s*(.+?)\s*$", line)
            if match:
                last_sync = parse_chrony_ref_time(match.group(1))
                if last_sync is None:
                    messages.append("cannot parse chrony reference time")
                continue
            match = re.match(
                r"^\s*System time\s*:\s*([+-]?[0-9]+(?:\.[0-9]+)?)\s*seconds\s+(fast|slow)\b",
                line,
            )
            if match:
                try:
                    value = float(match.group(1))
                except ValueError:
                    value = None
                if value is not None and math.isfinite(value):
                    if match.group(2) == "slow":
                        value = -abs(value)
                    else:
                        value = abs(value)
                    system_offset = round(value * 1000.0, 6)
                continue
            match = re.match(
                r"^\s*Last offset\s*:\s*([+-]?[0-9]+(?:\.[0-9]+)?)\s*seconds\b",
                line,
            )
            if match:
                try:
                    value = float(match.group(1))
                except ValueError:
                    value = None
                if value is not None and math.isfinite(value):
                    last_offset = round(value * 1000.0, 6)
                continue
            match = re.match(r"^\s*Leap status\s*:\s*(.*?)\s*$", line)
            if match:
                leap_found = True
                synchronized = match.group(1) == "Normal"
                continue
        if system_offset is not None:
            offset_ms = system_offset
        elif last_offset is not None:
            offset_ms = last_offset
        if not leap_found:
            messages.append("chronyc tracking did not report Leap status")
            synchronized = None

    managed = sentinel_file_managed(
        root_parts,
        ["chrony", "sources.d"],
        "sentinel.sources",
        "/etc/chrony/sources.d",
    )
    return {
        "service": "chrony",
        "available": True,
        "active": bool(active),
        "synchronized": synchronized,
        "server": server,
        "server_address": server_address,
        "offset_ms": offset_ms,
        "last_sync": last_sync,
        "managed": managed,
        "message": "; ".join(messages) if messages else None,
    }


def clean_status_text(value):
    if value is None:
        return None
    text = one_line(value, limit=NTP_STATUS_FIELD_LIMIT)
    return text if text else None


def sanitize_status_payload(payload):
    result = {
        "service": payload.get("service"),
        "available": bool(payload.get("available", False)),
        "active": bool(payload.get("active", False)),
        "synchronized": payload.get("synchronized"),
        "server": clean_status_text(payload.get("server")),
        "server_address": clean_status_text(payload.get("server_address")),
        "offset_ms": payload.get("offset_ms"),
        "last_sync": clean_status_text(payload.get("last_sync")),
        "managed": bool(payload.get("managed", False)),
        "message": clean_status_text(payload.get("message")),
    }
    if result["synchronized"] is not None:
        result["synchronized"] = bool(result["synchronized"])
    if result["offset_ms"] is not None:
        try:
            value = float(result["offset_ms"])
        except (TypeError, ValueError):
            value = None
        result["offset_ms"] = round(value, 6) if value is not None and math.isfinite(value) else None
    if result["service"] not in ("systemd-timesyncd", "chrony"):
        result["service"] = None
        result["available"] = False
        result["active"] = False
        result["managed"] = False
        if result["message"] is None:
            result["message"] = "no supported NTP service found"
    return result


def encode_status_payload(payload):
    text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    if len(text.encode("utf-8")) <= NTP_STATUS_LIMIT:
        return text
    trimmed = dict(payload)
    trimmed["message"] = clean_status_text(payload.get("message") or "status truncated")
    if isinstance(trimmed["message"], str):
        trimmed["message"] = trimmed["message"][:64]
    for key in ("server", "server_address", "last_sync"):
        if isinstance(trimmed.get(key), str):
            trimmed[key] = trimmed[key][:40]
    text = json.dumps(trimmed, ensure_ascii=False, separators=(",", ":"))
    if len(text.encode("utf-8")) <= NTP_STATUS_LIMIT:
        return text
    trimmed["server"] = None
    trimmed["server_address"] = None
    trimmed["last_sync"] = None
    text = json.dumps(trimmed, ensure_ascii=False, separators=(",", ":"))
    return text


def no_ntp_service_payload():
    return {
        "service": None,
        "available": False,
        "active": False,
        "synchronized": None,
        "server": None,
        "server_address": None,
        "offset_ms": None,
        "last_sync": None,
        "managed": False,
        "message": "no supported NTP service found",
    }


def command_ntp_status():
    try:
        try:
            _root_display, root_parts = resolve_ntp_etc_root()
        except NtpError:
            root_parts = None
        service, active = detect_ntp_service()
        if service is None:
            payload = no_ntp_service_payload()
        elif root_parts is None:
            payload = no_ntp_service_payload()
            payload["service"] = service
            payload["available"] = True
            payload["active"] = bool(active)
            payload["message"] = "NTP configuration root is invalid"
        elif service == "systemd-timesyncd":
            payload = collect_timesyncd_state(root_parts, active)
        else:
            payload = collect_chrony_state(root_parts, active)
        payload = sanitize_status_payload(payload)
        send_reply("ok " + encode_status_payload(payload))
        return 0
    except Exception as exc:
        payload = no_ntp_service_payload()
        payload["message"] = "status unavailable: " + one_line(str(exc), 80)
        send_reply("ok " + encode_status_payload(sanitize_status_payload(payload)))
        return 0


def command_guard(reader):
    lock_fd = None
    try:
        try:
            lock_fd = acquire_lock()
        except LockBusy:
            send_reply("busy")
            return 0
        except ControlError as exc:
            send_reply("error " + one_line(exc))
            return 1

        send_reply("ok")
        try:
            follow_up = reader.readline(GUARD_RELEASE_TIMEOUT)
        except InputTimeout:
            send_reply("error guard timeout")
            return 1
        except LineTooLong:
            send_reply("error guard command line too long")
            return 1
        except ControlError as exc:
            send_reply("error " + one_line(exc))
            return 1

        if follow_up is None:
            return 0
        if follow_up == "release":
            # Release the flock before acknowledging, so a client that waits
            # for the release ack can immediately acquire the lock itself.
            close_fd(lock_fd)
            lock_fd = None
            send_reply("ok")
            return 0

        send_reply("error unknown request")
        return 1
    finally:
        close_fd(lock_fd)


def command_restart(reader):
    lock_fd = None
    try:
        try:
            lock_fd = acquire_lock()
        except LockBusy:
            send_reply("busy")
            return 0
        except ControlError as exc:
            send_reply("error " + one_line(exc))
            return 1

        send_reply("ok")
        try:
            follow_up = reader.readline(RESTART_COMMIT_TIMEOUT)
        except InputTimeout:
            follow_up = None
        except LineTooLong:
            log_journal("restart-sentinel: commit line is too long; not restarting")
            return 1
        except ControlError as exc:
            log_journal("restart-sentinel: " + str(exc) + "; not restarting")
            return 1

        if follow_up is not None and follow_up != "commit":
            log_journal("restart-sentinel: expected commit line; not restarting")
            return 1

        if follow_up == "commit":
            # The backend waits for this second ok before returning HTTP 202.
            # If the client already disappeared, treat it like the EOF
            # fallback: log the sanitised reason and still perform the restart.
            try:
                send_reply("ok")
            except OSError as exc:
                detail = exc.strerror or str(exc) or exc.__class__.__name__
                log_journal("restart-sentinel: could not send commit ack: " + detail)
        detach_stdout()

        time.sleep(RESTART_DELAY)
        rc, output = run_systemctl(("restart", "sentinel.service"))
        if rc == 0:
            log_journal("restart-sentinel: sentinel.service restarted")
            return 0
        exit_code = rc if rc > 0 else 1
        log_journal(
            "restart-sentinel: systemctl restart sentinel.service failed "
            "(rc={}): {}".format(exit_code, one_line(output))
        )
        return exit_code
    finally:
        close_fd(lock_fd)


def command_reload():
    lock_fd = None
    try:
        try:
            lock_fd = acquire_lock()
        except LockBusy:
            send_reply("busy")
            return 0
        except ControlError as exc:
            send_reply("error " + one_line(exc))
            return 1

        rc, output = run_systemctl(("reload", "suricata.service"))
        if rc == 0:
            send_reply("ok")
            return 0
        exit_code = rc if rc > 0 else 1
        send_reply(
            "error reload-suricata failed (rc={}): {}".format(
                exit_code, one_line(output)
            )
        )
        return exit_code
    finally:
        close_fd(lock_fd)


def main(argv):
    os.umask(0o077)
    if len(argv) != 1:
        send_reply("error unexpected arguments")
        return 1

    reader = LineReader(0)
    try:
        request = reader.readline(FIRST_LINE_TIMEOUT)
    except InputTimeout:
        send_reply("error request timeout")
        return 1
    except LineTooLong:
        send_reply("error request line too long")
        return 1
    except ControlError as exc:
        send_reply("error " + one_line(exc))
        return 1
    if request is None:
        request = ""

    if request == "guard-upgrade":
        return command_guard(reader)
    if request == "restart-sentinel":
        return command_restart(reader)
    if request == "reload-suricata":
        return command_reload()
    if request == "ntp-status":
        return command_ntp_status()
    if request == "apply-ntp":
        return command_apply_ntp(reader)
    if request == "ntp-resync":
        return command_ntp_resync()
    send_reply("error unknown request")
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv))
    except BrokenPipeError:
        try:
            os.close(1)
        except OSError:
            pass
        sys.exit(1)
