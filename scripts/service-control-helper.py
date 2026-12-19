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
  anything else
    Reply "error unknown request" and exit non-zero.

The helper is a separate systemd unit and is not part of sentinel.service's
cgroup, so restarting sentinel.service does not kill the helper.

Test-only environment variables SENTINEL_CONTROL_UPGRADE_LOCK and
SENTINEL_CONTROL_TEST_PATH are honored only when SENTINEL_CONTROL_TESTING=1;
the production unit does not set them, so the live helper always uses the fixed
lock path and fixed systemctl search PATH.
"""

import errno
import fcntl
import os
import select
import stat
import subprocess
import sys
import time

DEFAULT_LOCK_PATH = "/var/lib/sentinel/upgrade/.upgrade-rollback.lock"
DEFAULT_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
TESTING_ENV = "SENTINEL_CONTROL_TESTING"
FIRST_LINE_TIMEOUT = 5.0
GUARD_RELEASE_TIMEOUT = 300.0
RESTART_COMMIT_TIMEOUT = 5.0
RESTART_DELAY = 2.0
MAX_LINE_BYTES = 4096
ERROR_LIMIT = 300


class ControlError(Exception):
    """An operational/protocol error that can be reported to the client."""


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


def testing_enabled():
    return os.environ.get(TESTING_ENV) == "1"


def resolve_lock_path():
    if testing_enabled():
        raw = os.environ.get("SENTINEL_CONTROL_UPGRADE_LOCK") or DEFAULT_LOCK_PATH
    else:
        raw = DEFAULT_LOCK_PATH
    if not os.path.isabs(raw) or raw.endswith("/"):
        raise ControlError("upgrade lock path is not an absolute file path")
    parts = [part for part in raw.split("/") if part != ""]
    if not parts or any(part in (".", "..") for part in parts):
        raise ControlError("upgrade lock path contains a forbidden component")
    directory = "/" + "/".join(parts[:-1])
    name = parts[-1]
    if name in ("", ".", ".."):
        raise ControlError("invalid upgrade lock file name")
    return directory, name


def map_directory_error(exc):
    if exc.errno == errno.ELOOP:
        return ControlError("upgrade state directory must not contain symlink components")
    if exc.errno == errno.ENOTDIR:
        return ControlError("upgrade state directory path is not a directory")
    if exc.errno == errno.EACCES:
        return ControlError("permission denied opening upgrade state directory")
    return ControlError("cannot open upgrade state directory: " + (exc.strerror or str(exc)))


def open_state_dir(directory):
    """Open directory via openat walk from /, rejecting symlink components.

    The final state directory is created with mkdir(..., dir_fd, 0o700) when
    missing, and checked with fstat on the opened fd: directory, owned by the
    current euid (root for the live helper), and no group/other write bits.
    No path-based chmod is performed.
    """
    if not os.path.isabs(directory):
        raise ControlError("upgrade state directory is not absolute")
    components = []
    for part in directory.split("/"):
        if part == "":
            continue
        if part in (".", ".."):
            raise ControlError("upgrade state directory contains a forbidden component")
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
                    raise ControlError("upgrade state directory parent is missing")
                try:
                    os.mkdir(component, 0o700, dir_fd=current)
                except FileExistsError:
                    pass
                except OSError as exc:
                    raise ControlError(
                        "cannot create upgrade state directory: " + (exc.strerror or str(exc))
                    )
                try:
                    next_fd = os.open(component, component_flags, dir_fd=current)
                except OSError as exc:
                    raise map_directory_error(exc)
            except OSError as exc:
                raise map_directory_error(exc)
            os.close(current)
            current = next_fd

        info = os.fstat(current)
        if not stat.S_ISDIR(info.st_mode):
            raise ControlError("upgrade state directory is not a directory")
        if info.st_uid != os.geteuid():
            raise ControlError("upgrade state directory is not owned by the current user")
        if info.st_mode & 0o022:
            raise ControlError("upgrade state directory allows group/other writes")
        return current
    except BaseException:
        close_fd(current)
        raise


def acquire_lock():
    """Acquire the non-blocking exclusive lock, returning its fd.

    Raises LockBusy when held elsewhere, ControlError for unsafe/IO errors.
    """
    directory, lock_name = resolve_lock_path()
    dir_fd = open_state_dir(directory)
    try:
        flags = os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
        try:
            lock_fd = os.open(lock_name, flags, 0o600, dir_fd=dir_fd)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EISDIR, errno.ENOTDIR):
                raise ControlError(
                    "upgrade lock file must not be a symlink or non-regular file"
                )
            if exc.errno == errno.EACCES:
                raise ControlError("permission denied opening upgrade lock file")
            raise ControlError(
                "cannot open upgrade lock file: " + (exc.strerror or str(exc))
            )
    finally:
        close_fd(dir_fd)

    try:
        info = os.fstat(lock_fd)
        if not stat.S_ISREG(info.st_mode):
            raise ControlError("upgrade lock file is not a regular file")
        if info.st_uid != os.geteuid():
            raise ControlError("upgrade lock file is not owned by the current user")
        if stat.S_IMODE(info.st_mode) != 0o600:
            try:
                os.fchmod(lock_fd, 0o600)
            except OSError as exc:
                raise ControlError(
                    "cannot restrict upgrade lock file permissions: "
                    + (exc.strerror or str(exc))
                )
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise LockBusy()
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EAGAIN):
                raise LockBusy()
            raise ControlError("cannot lock upgrade lock file: " + (exc.strerror or str(exc)))
        return lock_fd
    except BaseException:
        close_fd(lock_fd)
        raise


def find_systemctl():
    """Resolve systemctl from a fixed PATH (plus a gated test-only prefix)."""
    test_path = os.environ.get("SENTINEL_CONTROL_TEST_PATH", "") if testing_enabled() else ""
    search_path = (test_path + ":" if test_path else "") + DEFAULT_PATH
    for directory in search_path.split(":"):
        if not directory:
            continue
        candidate = os.path.join(directory, "systemctl")
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def run_systemctl(args):
    executable = find_systemctl()
    if executable is None:
        return 127, "systemctl not found in fixed PATH"
    try:
        completed = subprocess.run(
            [executable] + list(args),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    except OSError as exc:
        return 126, "cannot execute systemctl: " + (exc.strerror or str(exc))
    output = (completed.stdout or b"") + (completed.stderr or b"")
    return completed.returncode, output.decode("utf-8", "replace")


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
